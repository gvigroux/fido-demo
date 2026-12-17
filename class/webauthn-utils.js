const crypto = require("crypto");
const base64url = require("base64url");
const cbor = require("cbor");
const fs = require("fs");
const database = require("../class/database");
const config = require("../config.json");
const { Certificate } = require("@fidm/x509");

/**
 * Supported EC curves (WebAuthn ES256/ES384/ES512).
 * coseCrv: COSE "crv" value, alg: COSE "alg" value, hash: signature digest,
 * coordLen: bytes per coordinate, spkiPrefix: DER header turning a raw
 * uncompressed point (0x04||x||y) into a SubjectPublicKeyInfo.
 */
const EC_CURVES = {
  "P-256": {
    coseCrv: 1,
    alg: -7,
    hash: "SHA256",
    coordLen: 32,
    spkiPrefix: "3059301306072a8648ce3d020106082a8648ce3d030107034200",
  },
  "P-384": {
    coseCrv: 2,
    alg: -35,
    hash: "SHA384",
    coordLen: 48,
    spkiPrefix: "3076301006072a8648ce3d020106052b81040022036200",
  },
  "P-521": {
    coseCrv: 3,
    alg: -36,
    hash: "SHA512",
    coordLen: 66,
    spkiPrefix: "30819b301006072a8648ce3d020106052b8104002303818600",
  },
};

// Curves accepted by the server, configured in config.json ("ecCurves")
const allowedCurves = config.ecCurves || ["P-256", "P-384", "P-521"];
for (const name of allowedCurves)
  if (!EC_CURVES[name])
    throw new Error(`Unknown EC curve in config.json: ${name}`);

/**
 * Post-quantum signature algorithms (ML-DSA, FIPS 204) as registered in the IANA
 * COSE Algorithms registry (RFC 9964): coseAlg, raw public key length (FIPS 204),
 * and the last byte of the NIST signature OID 2.16.840.1.101.3.4.3.x
 * (checked against Node/OpenSSL SPKI output).
 * COSE key type is AKP (kty 7), public key in label -1 (pub).
 */
const PQC_ALGS = {
  "ML-DSA-44": { coseAlg: -48, pubLen: 1312, oidLast: 0x11 },
  "ML-DSA-65": { coseAlg: -49, pubLen: 1952, oidLast: 0x12 },
  "ML-DSA-87": { coseAlg: -50, pubLen: 2592, oidLast: 0x13 },
};

// PQC algorithms accepted by the server, configured in config.json ("pqcAlgs")
const allowedPqc = config.pqcAlgs || Object.keys(PQC_ALGS);
for (const name of allowedPqc)
  if (!PQC_ALGS[name])
    throw new Error(`Unknown PQC algorithm in config.json: ${name}`);

// Attestation formats this server can verify (see verifyAuthenticatorAttestationResponse)
const SUPPORTED_ATTESTATION_FORMATS = ["fido-u2f", "packed"];

// WebAuthn credentialProtectionPolicy values (CTAP 2.1 credProtect)
const CRED_PROTECT_POLICIES = [
  "userVerificationOptional",
  "userVerificationOptionalWithCredentialIDList",
  "userVerificationRequired",
];

// WebAuthn L3 hints
const HINTS = ["security-key", "client-device", "hybrid"];

/**
 * Returns the attestation formats to advertise: requested formats restricted to
 * those supported by the server. Empty array means "do not send attestationFormats".
 * @param  {Array} requested - format names from the client (optional)
 * @return {Array}
 */
let selectAttestationFormats = (requested) => {
  if (!Array.isArray(requested)) return [];
  return requested.filter((f) => SUPPORTED_ATTESTATION_FORMATS.includes(f));
};

/**
 * Returns the EC curves to offer for a registration: the curves requested by the
 * client, restricted to those enabled in config.json. Falls back to all enabled
 * curves when the request is empty or contains no enabled curve.
 * @param  {Array} requested - curve names from the client (optional)
 * @return {Array}           - curve names
 */
let selectKeyAlgs = (requestedCurves, requestedPqc) => {
  const ec = Array.isArray(requestedCurves)
    ? requestedCurves.filter((c) => allowedCurves.includes(c))
    : [];
  const pq = Array.isArray(requestedPqc)
    ? requestedPqc.filter((c) => allowedPqc.includes(c))
    : [];
  // Fallback to every enabled algorithm only when nothing is selected at all
  if (ec.length === 0 && pq.length === 0) return [...allowedCurves, ...allowedPqc];
  return [...ec, ...pq];
};

/**
 * COSE alg identifier of a key algorithm name ("P-256" or "ML-DSA-65").
 */
let coseAlgOf = (name) =>
  EC_CURVES[name] ? EC_CURVES[name].alg : PQC_ALGS[name].coseAlg;

/**
 * U2F Presence constant
 */
let U2F_USER_PRESENTED = 0x01;

/**
 * Takes signature, data and PEM public key and tries to verify signature
 * @param  {Buffer} signature
 * @param  {Buffer} data
 * @param  {String} publicKey - PEM encoded public key
 * @param  {String} hash      - digest algorithm (SHA256, SHA384, SHA512)
 * @return {Boolean}
 */
let verifySignature = (signature, data, publicKey, hash = "SHA256") => {
  // ML-DSA signs the message directly (no pre-hash): hash is null
  if (hash === null) return crypto.verify(null, data, publicKey, signature);
  return crypto.createVerify(hash).update(data).verify(publicKey, signature);
};

/**
 * Returns the ML-DSA algorithm name matching a raw public key length, or undefined.
 * @param  {Number} length
 * @return {String|undefined}
 */
let pqcNameByLength = (length) =>
  Object.keys(PQC_ALGS).find((name) => PQC_ALGS[name].pubLen === length);

/**
 * DER TLV encoder (definite lengths up to 65535 bytes).
 */
let derTLV = (tag, parts) => {
  const body = Buffer.concat(parts);
  const len = body.length;
  let lenBytes;
  if (len < 0x80) lenBytes = Buffer.from([len]);
  else if (len < 0x100) lenBytes = Buffer.from([0x81, len]);
  else lenBytes = Buffer.from([0x82, len >> 8, len & 0xff]);
  return Buffer.concat([Buffer.from([tag]), lenBytes, body]);
};

/**
 * Encodes a raw ML-DSA public key as SubjectPublicKeyInfo (PEM-ready DER).
 * AlgorithmIdentifier has no parameters for ML-DSA.
 */
let pqcSpki = (name, pub) => {
  const oid = Buffer.from([
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    PQC_ALGS[name].oidLast,
  ]);
  const algId = derTLV(0x30, [oid]);
  const bitString = derTLV(0x03, [Buffer.from([0x00]), pub]);
  return derTLV(0x30, [algId, bitString]);
};

/**
 * Returns the curve name (e.g. "P-384") of a COSE-encoded EC public key
 * @param  {Buffer} COSEPublicKey
 * @return {String|undefined}
 */
let curveNameFromCose = (COSEPublicKey) => {
  const coseStruct = cbor.decodeAllSync(COSEPublicKey)[0];
  // AKP (kty 7): identify the ML-DSA variant by COSE alg
  if (coseStruct.get(1) === 7)
    return Object.keys(PQC_ALGS).find(
      (name) => PQC_ALGS[name].coseAlg === coseStruct.get(3)
    );
  const crv = coseStruct.get(-1);
  return Object.keys(EC_CURVES).find((name) => EC_CURVES[name].coseCrv === crv);
};

/**
 * Returns the public key PEM and digest for a stored raw public key
 * (EC uncompressed point or ML-DSA public key). Digest is null for ML-DSA.
 * @param  {Buffer} raw
 * @return {String}
 */
let rawPublicKeyToPem = (raw) => {
  const pqc = pqcNameByLength(raw.length);
  if (pqc) return formatPEM(pqcSpki(pqc, raw).toString("base64"), "PUBLIC KEY");
  return ASN1toPEM(raw);
};

let hashForRawKey = (raw) => {
  if (pqcNameByLength(raw.length)) return null;
  return curveFromRawKey(raw).hash;
};

/**
 * Returns the curve entry matching a raw uncompressed point (0x04||x||y)
 * @param  {Buffer} rawKey
 * @return {Object} EC_CURVES entry (with name)
 */
let curveFromRawKey = (rawKey) => {
  for (const name of Object.keys(EC_CURVES)) {
    const curve = EC_CURVES[name];
    if (rawKey.length === 1 + 2 * curve.coordLen && rawKey[0] === 0x04)
      return { name, ...curve };
  }
  throw new Error("Unsupported EC public key");
};

/**
 * Returns the digest algorithm for a COSE alg identifier (used by packed attestation)
 * @param  {Number} alg - COSE alg
 * @return {String}
 */
let hashForCoseAlg = (alg) => {
  const curve = Object.values(EC_CURVES).find((c) => c.alg === alg);
  if (curve) return curve.hash;
  if (Object.values(PQC_ALGS).some((p) => p.coseAlg === alg)) return null;
  return "SHA256"; // RS256 and anything else
};

/**
 * Returns base64url encoded buffer of the given length
 * @param  {Number} len - length of the buffer
 * @return {String}     - base64url random buffer
 */
let randomBase64URLBuffer = (len) => {
  len = len || 32;
  let buff = crypto.randomBytes(len);
  return base64url(buff);
};

/**
 * Generates makeCredentials request
 * @param  {String} username       - username
 * @param  {String} displayName    - user's personal display name
 * @param  {String} userId             - user's base64url encoded id
 * @return {MakePublicKeyCredentialOptions} - server encoded make credentials request
 */
let authenticatorMakeCredential = (userId, username, displayName, body, origin) => {
  const rpId = new URL(origin).hostname;

  userVerification = body.userVerification ?? "preferred";
  discoverableCredential = body.discoverableCredential;
  authenticatorAttachment = body.authenticatorAttachment;

  let requireResidentKey = false;
  if (discoverableCredential == "required") requireResidentKey = true;

  // Manage extensions
  let extensions = {};
  if (body.useExtensionUcm == "yes") extensions["uvm"] = true;
  if (body.useExtensionCredProps == "yes") extensions["credProps"] = true;
  // CTAP 2.1 credProtect (WebAuthn credentialProtectionPolicy)
  if (CRED_PROTECT_POLICIES.includes(body.credProtect))
    extensions["credentialProtectionPolicy"] = body.credProtect;
  // CTAP 2.1 minPinLength
  if (body.minPinLength === "yes") extensions["minPinLength"] = true;
  // WebAuthn L2/L3 largeBlob (registration support only)
  if (["preferred", "required"].includes(body.largeBlob))
    extensions["largeBlob"] = { support: body.largeBlob };

  // Attestation conveyance: "direct" or "enterprise" (CTAP 2.1 enterpriseAttestation)
  const attestation = body.attestation === "enterprise" ? "enterprise" : "direct";

  let json = {
    attestation: attestation,
    authenticatorSelection: {
      requireResidentKey: requireResidentKey,
      residentKey: discoverableCredential,
      userVerification: userVerification,
    },
    extensions: extensions,
    challenge: randomBase64URLBuffer(32),
    pubKeyCredParams: [
      ...selectKeyAlgs(body.ecCurves, body.pqcAlgs).map((name) => ({
        type: "public-key",
        alg: coseAlgOf(name), // -7 ES256, -35 ES384, -36 ES512, -48/-49/-50 ML-DSA
      })),
      {
        type: "public-key",
        alg: -257, // Value registered by this specification for "RS256"
      },
    ],
    rp: {
      id: rpId,
      name: "Thales FIDO Demo",
    },
    timeout: 90000,
    user: {
      id: userId,
      name: username,
      displayName: displayName,
    },
  };

  if (authenticatorAttachment != "all")
    json.authenticatorSelection.authenticatorAttachment =
      authenticatorAttachment;

  // Exclude credentials
  if (body.excludeCredentials === "yes") {
    const credentials = database.getActiveCredentials(userId) || [];
    json.excludeCredentials = credentials.map((cred) => ({
      id: cred.credId,
      type: "public-key",
    }));
  }

  // WebAuthn L3 hints (client UI guidance)
  if (HINTS.includes(body.hints)) json.hints = [body.hints];

  // WebAuthn L3 attestationFormats: only formats the server can verify
  const formats = selectAttestationFormats(body.attestationFormats);
  if (formats.length > 0) json.attestationFormats = formats;

  return json;
};

/**
 * Generates getAssertion request
 * @param  {Array} authenticators              - list of registered authenticators
 * @return {PublicKeyCredentialRequestOptions} - server encoded get assertion request
 */
let authenticatorGetAssertion = (body, authenticators, origin) => {
  userVerification = body.userVerification ?? "preferred";

  const rpId = new URL(origin).hostname;

  let json = {
    challenge: randomBase64URLBuffer(32),
    rpId: rpId,
    timeout: 90000,
    userVerification: userVerification,
  };

  if (body.allowCredentials === "yes") {
    json.allowCredentials = (authenticators || []).map((authr) => ({
      type: "public-key",
      id: authr.credId,
      // transports: ['usb', 'nfc', 'ble'] // décommenter si nécessaire
    }));
  }
  return json;
};

/**
 * Returns SHA-256 digest of the given data.
 * @param  {Buffer} data - data to hash
 * @return {Buffer}      - the hash
 */
let hash = (data) => {
  return crypto.createHash("SHA256").update(data).digest();
};

/**
 * Takes COSE encoded public key and converts it to RAW PKCS ECDHA key
 * @param  {Buffer} COSEPublicKey - COSE encoded public key
 * @return {Buffer}               - RAW PKCS encoded public key
 */
let COSEECDHAtoPKCS = (COSEPublicKey) => {
  /* 
       +------+-------+-------+---------+----------------------------------+
       | name | key   | label | type    | description                      |
       |      | type  |       |         |                                  |
       +------+-------+-------+---------+----------------------------------+
       | crv  | 2     | -1    | int /   | EC Curve identifier - Taken from |
       |      |       |       | tstr    | the COSE Curves registry         |
       |      |       |       |         |                                  |
       | x    | 2     | -2    | bstr    | X Coordinate                     |
       |      |       |       |         |                                  |
       | y    | 2     | -3    | bstr /  | Y Coordinate                     |
       |      |       |       | bool    |                                  |
       |      |       |       |         |                                  |
       | d    | 2     | -4    | bstr    | Private key                      |
       +------+-------+-------+---------+----------------------------------+
    */

  let coseStruct = cbor.decodeAllSync(COSEPublicKey)[0];
  // AKP (ML-DSA): the raw public key is in label -1
  if (coseStruct.get(1) === 7) return Buffer.from(coseStruct.get(-1));
  let tag = Buffer.from([0x04]);
  let x = coseStruct.get(-2);
  let y = coseStruct.get(-3);

  return Buffer.concat([tag, x, y]);
};

/**
 * Convert binary certificate or public key to an OpenSSL-compatible PEM text format.
 * @param  {Buffer} buffer - Cert or PubKey buffer
 * @return {String}             - PEM
 */
let ASN1toPEM = (pkBuffer) => {
  if (!Buffer.isBuffer(pkBuffer))
    throw new Error("ASN1toPEM: pkBuffer must be Buffer.");

  let type;
  const isRawEcKey =
    pkBuffer[0] == 0x04 &&
    Object.values(EC_CURVES).some(
      (c) => pkBuffer.length === 1 + 2 * c.coordLen
    );
  if (isRawEcKey) {
    /*
            Raw uncompressed EC point -> SubjectPublicKeyInfo:
            SEQUENCE {
              SEQUENCE {
                 OBJECTIDENTIFIER 1.2.840.10045.2.1 (ecPublicKey)
                 OBJECTIDENTIFIER curve (P-256 / P-384 / P-521)
              }
              BITSTRING <raw public key>
            }
            The header is constant per curve (see EC_CURVES.spkiPrefix).
        */
    const curve = curveFromRawKey(pkBuffer);
    pkBuffer = Buffer.concat([Buffer.from(curve.spkiPrefix, "hex"), pkBuffer]);

    type = "PUBLIC KEY";
  } else {
    type = "CERTIFICATE";
  }

  let b64cert = pkBuffer.toString("base64");
  return formatPEM(b64cert, type);

  /*
    let PEMKey = '';
    for(let i = 0; i < Math.ceil(b64cert.length / 64); i++) {
        let start = 64 * i;

        PEMKey += b64cert.substr(start, 64) + '\n';
    }

    PEMKey = `-----BEGIN ${type}-----\n` + PEMKey + `-----END ${type}-----\n`;
    
    return PEMKey
    */
};

let formatPEM = (b64cert, type = "CERTIFICATE") => {
  let PEMKey = "";
  for (let i = 0; i < Math.ceil(b64cert.length / 64); i++) {
    let start = 64 * i;
    PEMKey += b64cert.substr(start, 64) + "\n";
  }
  PEMKey = `-----BEGIN ${type}-----\n` + PEMKey + `-----END ${type}-----\n`;
  return PEMKey;
};

/**
 * Parses authenticatorData buffer.
 * @param  {Buffer} buffer - authenticatorData buffer
 * @return {Object}        - parsed authenticatorData struct
 */
let parseMakeCredAuthData = (buffer) => {
  let rpIdHash = buffer.slice(0, 32);
  buffer = buffer.slice(32);
  let flagsBuf = buffer.slice(0, 1);
  buffer = buffer.slice(1);
  let flags = flagsBuf[0];
  let counterBuf = buffer.slice(0, 4);
  buffer = buffer.slice(4);
  let counter = counterBuf.readUInt32BE(0);
  let aaguid = buffer.slice(0, 16);
  buffer = buffer.slice(16);
  let credIDLenBuf = buffer.slice(0, 2);
  buffer = buffer.slice(2);
  let credIDLen = credIDLenBuf.readUInt16BE(0);
  let credID = buffer.slice(0, credIDLen);
  buffer = buffer.slice(credIDLen);
  let COSEPublicKey = buffer;

  return {
    rpIdHash,
    flagsBuf,
    flags,
    counter,
    counterBuf,
    aaguid,
    credID,
    COSEPublicKey,
  };
};

let verifyAuthenticatorAttestationResponse = (
  webAuthnResponse,
  acceptedKeyAlgs = [...allowedCurves, ...allowedPqc]
) => {
  console.log("verifyAuthenticatorAttestationResponse");

  //webAuthResponse.clientExtensionResults

  let attestationBuffer = base64url.toBuffer(
    webAuthnResponse.response.attestationObject
  );
  let attestationObject = cbor.decodeAllSync(attestationBuffer)[0];

  console.log("Attestation received: " + attestationObject.fmt);

  let authDataBuffer = attestationObject.authData;
  attestationObject.authData = parseMakeCredAuthData(authDataBuffer);
  let clientDataHash = hash(
    base64url.toBuffer(webAuthnResponse.response.clientDataJSON)
  );

  let response = {
    verified: false,
    fmt: attestationObject.fmt,
    message: "",
    log: "",
    attestationObject: attestationObject,
  };

  // Reject credentials whose EC curve is not enabled in config.json
  const curveName = curveNameFromCose(attestationObject.authData.COSEPublicKey);
  if (!acceptedKeyAlgs.includes(curveName)) {
    response.message = "Unsupported key curve [" + curveName + "]";
    return response;
  }

  if (attestationObject.fmt === "fido-u2f")
    response = u2fAttestation(attestationObject, clientDataHash);
  else if (
    attestationObject.fmt === "packed" &&
    attestationObject.attStmt.x5c !== undefined
  )
    response = packedAttestation(
      attestationObject,
      clientDataHash,
      authDataBuffer
    );
  else if (
    attestationObject.fmt === "packed" &&
    attestationObject.attStmt.x5c === undefined
  )
    response = packedSelfAttestation(
      attestationObject,
      clientDataHash,
      authDataBuffer
    );
  else if (ctapMakeCredResp.fmt === "android-safetynet")
    response = androidSafetynetAttestation(attestationObject, clientDataHash);
  /*
    else if (ctapMakeCredResp.fmt === "android-key")
    {
        let authrDataStruct = parseMakeCredAuthData(ctapMakeCredResp.authData);

        let clientDataHash  = hash(base64url.toBuffer(webAuthnResponse.response.clientDataJSON))
        let publicKey       = COSEECDHAtoPKCS(authrDataStruct.COSEPublicKey)        

        // Step 1 - Verify that sig is a valid signature
        let signatureBase   = Buffer.concat([ctapMakeCredResp.authData, clientDataHash]);
        let PEMCertificate = ASN1toPEM(ctapMakeCredResp.attStmt.x5c[0]);
        let signature      = ctapMakeCredResp.attStmt.sig;
        response.verified = verifySignature(signature, signatureBase, PEMCertificate);
        if( !response.verified ) response.message = "Invalid Signature";

        // Save cert
        let filename = "cert/" + crypto.createHash('md5').update(authrDataStruct.credID).digest("hex") + ".crt";
        fs.writeFileSync( "static/" + filename, PEMCertificate);

        if(response.verified) {
            response.authrInfo = {
                fmt: ctapMakeCredResp.fmt,
                aaguid: authrDataStruct.aaguid.toString('hex'),
                publicKey: base64url.encode(publicKey),
                counter: authrDataStruct.counter,
                credID: base64url.encode(authrDataStruct.credID),
                cert: filename
            }
        }
    }
    */ else {
    response.authrInfo = {
      fmt: attestationObject.fmt,
    };
    response.message =
      "Unsupported attestation [" + attestationObject.fmt + "]";
  }

  if (response.verified == true)
    response.info = buildRegistrationInfo(webAuthnResponse, attestationObject);

  // Format attestationObject for logs
  if (response.verified == true) {
    attestationLog = { attStmt: { x5c: [] }, authData: { credentialData: {} } };

    // Prepare "attStmt"
    attestationLog.attStmt.sig =
      attestationObject.attStmt.sig.toString("base64");
    (attestationObject.attStmt.x5c || []).forEach((x5c) =>
      attestationLog.attStmt.x5c.push(x5c.toString("base64"))
    );

    // Prepare "credentialData"
    attestationLog.authData.credentialData.aaguid =
      attestationObject.authData.aaguid.toString("base64");
    attestationLog.authData.credentialData.credentialId =
      attestationObject.authData.credID.toString("base64");
    attestationLog.authData.credentialData.rpIdHash =
      attestationObject.authData.rpIdHash.toString("base64");
    attestationLog.authData.credentialData.signatureCounter =
      attestationObject.authData.signatureCounter;

    // Prepare "fmt"
    attestationLog.fmt = attestationObject.fmt;

    // Assign the log object
    response.attestationObject = attestationLog;

    /*
              "credentialData": {
        "aaguid": "AAAAAAAAAAAAAAAAAAAAAA==",
        "credentialId": "aRaHCZ8z63X946K6WFwE5+Naqcc0P3mw46/23s4dHMc5xmjuAmVav4wiAl1LjHlimW2ABKYFl4govGNffdNrktNiU6xr8qNSCh+mqP5MJI6DRq4Z65o5QkABkG1ElcZXsO83ACCFL9JAeRj9X9ufqG4qC31v91Sjk9v2gunfnrcda6fRtNBA9yn9/ONoxbzuXg5LeGV7MRM6NNUwrCREYQ==",
        "publicKey": {
          "1": 2,
          "3": -7,
          "-1": 1,
          "-2": "ia56X+doqE2bb+rmkT5gM6jQZe2zfb6xAHR55uM6Lyc=",
          "-3": "fWnMFdHhu9An/oguPJLHTarRHdFCjGTEiO9lOW8hJmE="
        }
      },
      "flags": {
        "AT": true,
        "ED": false,
        "UP": true,
        "UV": false,
        "value": 65
      },
      "rpIdHash": "xGzvgq0bVGR3WR0Aiwh1nsPm0uy085R0v+ppaZJdA7c=",
      "signatureCounter": 0   },
    "fmt": "fido-u2f"
      */
  }

  return response;
};

function saveCertificate(aaguid, data) {
  //let filename = "cert/" + crypto.createHash('md5').update(data).digest("hex") + ".crt";
  let filename = "aaguid/" + aaguid + ".crt";
  if (!fs.existsSync("static/" + filename))
    fs.writeFileSync("static/" + filename, data);
  return filename;
}

function u2fAttestation(attestationObject, clientDataHash) {
  if (!(attestationObject.authData.flags & U2F_USER_PRESENTED)) {
    console.log("User presented FLAG");
    return { verified: false, message: "User presented FLAG" };
  }

  let reservedByte = Buffer.from([0x00]);
  let publicKey = COSEECDHAtoPKCS(attestationObject.authData.COSEPublicKey);
  let signatureBase = Buffer.concat([
    reservedByte,
    attestationObject.authData.rpIdHash,
    clientDataHash,
    attestationObject.authData.credID,
    publicKey,
  ]);

  let PEMCertificate = ASN1toPEM(attestationObject.attStmt.x5c[0]);
  let signature = attestationObject.attStmt.sig;

  let maxTrailingZero = 0;
  for (let i = 0; i < signature.length; i++) {
    if (signature.readInt8(i) === 0) maxTrailingZero = i + 1;
    else break;
  }
  if (maxTrailingZero > 0) {
    console.log("WARNING - I modify the length");
    signature = signature.slice(maxTrailingZero);
  }

  if (!verifySignature(signature, signatureBase, PEMCertificate)) {
    console.log("Invalid Signature");
    return { verified: false, message: "Invalid Signature" };
  }

  // Try to detect device
  let cert = Certificate.fromPEM(PEMCertificate);
  let aaguid = "";

  // The certificate should contain the product ID in this OID
  for (let i = 0; i < cert.extensions.length; i++) {
    if (cert.extensions[i].oid === "1.3.6.1.4.1.45724.1.1.4") {
      aaguid = cert.extensions[i].value.slice(2);
      break;
    }
  }

  // Try to get the first OID
  if (aaguid.length <= 0) {
    for (let i = 0; i < cert.extensions.length; i++) {
      // Transport OID "1.3.6.1.4.1.45724.2.1.1"
      if (
        cert.extensions[i].oid.indexOf("1.3.6.1.4.1.") == 0 &&
        cert.extensions[i].oid.indexOf("1.3.6.1.4.1.45724.2.1.1") !== 0
      ) {
        aaguid = cert.extensions[i].value;
        break;
      }
    }
  }

  // Save cert
  aaguid = convertAAGUID(aaguid);
  let filename = saveCertificate(aaguid, PEMCertificate);

  console.log("U2F Attestation Verified");

  let authrInfo = {
    fmt: "fido-u2f",
    aaguid: aaguid,
    publicKey: base64url.encode(publicKey),
    counter: attestationObject.authData.counter,
    credID: base64url.encode(attestationObject.authData.credID),
    cert: filename,
  };

  return {
    verified: true,
    authrInfo: authrInfo,
    message: "OK",
    attestationObject: attestationObject,
  };
}

/**
 * Validate packed attestation
 * @param  {Buffer} attestationObject   - ctapMakeCred buffer
 * @param  {String} clientDataHash      - hash
 * @param  {String} authDataBuffer      - Original buffer
 * @return {Object}                     - parsed authenticatorData struct
 */
let packedAttestation = (attestationObject, clientDataHash, authDataBuffer) => {
  // https://www.w3.org/TR/webauthn/#packed-attestation

  let publicKey = COSEECDHAtoPKCS(attestationObject.authData.COSEPublicKey);

  // Step 1 - Verify that sig is a valid signature
  let signatureBase = Buffer.concat([authDataBuffer, clientDataHash]);
  let PEMCertificate = ASN1toPEM(attestationObject.attStmt.x5c[0]);
  let signature = attestationObject.attStmt.sig;

  let signatureLog = {
    data: base64url.encode(signatureBase),
    PEMCertificate: PEMCertificate,
    signature: base64url.encode(signature),
  };

  if (
    !verifySignature(
      signature,
      signatureBase,
      PEMCertificate,
      hashForCoseAlg(attestationObject.attStmt.alg)
    )
  ) {
    console.log("invalid Signature");
    return {
      verified: false,
      message: "invalid Signature",
      signatureLog: signatureLog,
    };
  }

  // Save cert
  //let filename = saveCertificate(PEMCertificate);

  // Step 2 - ???

  // Step 3 - if OID 1.3.6.1.4.1.45724.1.1.4 (id-fido-gen-ce-aaguid)
  //          verify that the value of this extension matches the aaguid in authenticatorData.

  // DEBUG: PEMCertificate = fs.readFileSync("cert/card.crt");
  //PEMCertificate = fs.readFileSync("cert/ctap_fpvcFk2ZxU8RsZDihqbO23ARBn4sKK_Y0akjna8tAhIt2vfCWgw29_F5KrWFaAb4-PEjYjW_lqPMgccDmwrEVu6CaEQsEaektvPLiig.crt");

  let cert = Certificate.fromPEM(PEMCertificate);
  for (let i = 0; i < cert.extensions.length; i++) {
    if (cert.extensions[i].oid === "1.3.6.1.4.1.45724.1.1.4") {
      let certValue = cert.extensions[i].value.slice(2);

      //IT WAS NOT WORKING FOR THE FIDO CARD (R&D BUG - to be reactivated later)
      if (!certValue.equals(attestationObject.authData.aaguid)) {
        let log =
          "Invalid AAGUID [" +
          JSON.stringify(attestationObject.authData.aaguid) +
          "] [" +
          JSON.stringify(certValue) +
          "]";
        console.log(log);
        return {
          verified: false,
          message:
            "invalid AAGUID in the cert at OID [1.3.6.1.4.1.45724.1.1.4]",
          log: log,
        };
      }
      break;
    }
  }

  // Save cert
  aaguid = convertAAGUID(attestationObject.authData.aaguid);
  let filename = saveCertificate(aaguid, PEMCertificate);

  let authrInfo = {
    fmt: attestationObject.fmt,
    aaguid: aaguid,
    publicKey: base64url.encode(publicKey),
    counter: attestationObject.authData.counter,
    credID: base64url.encode(attestationObject.authData.credID),
    cert: filename,
  };

  console.log("Attestation is valid");
  return {
    verified: true,
    authrInfo: authrInfo,
    message: "OK",
    attestationObject: attestationObject,
    signatureLog: signatureLog,
  };
};

/**
 * Validate packed self attestation (no x5c): the signature is made with the
 * credential private key, so it is verified with the credential public key.
 * The attStmt alg must equal the alg of the credential key. Works for EC and ML-DSA.
 * @param  {Object} attestationObject - parsed attestation object
 * @param  {Buffer} clientDataHash    - SHA-256 of clientDataJSON
 * @param  {Buffer} authDataBuffer    - raw authenticatorData
 * @return {Object}
 */
let packedSelfAttestation = (attestationObject, clientDataHash, authDataBuffer) => {
  const coseKey = attestationObject.authData.COSEPublicKey;
  const keyAlg = cbor.decodeAllSync(coseKey)[0].get(3);
  const publicKey = COSEECDHAtoPKCS(coseKey);
  const PEM = rawPublicKeyToPem(publicKey);
  const signature = attestationObject.attStmt.sig;
  const signatureBase = Buffer.concat([authDataBuffer, clientDataHash]);

  const signatureLog = {
    data: base64url.encode(signatureBase),
    PEMCertificate: PEM,
    signature: base64url.encode(signature),
  };

  if (attestationObject.attStmt.alg !== keyAlg)
    return {
      verified: false,
      message: "Self attestation alg does not match the credential key",
      signatureLog: signatureLog,
    };

  if (!verifySignature(signature, signatureBase, PEM, hashForCoseAlg(keyAlg)))
    return { verified: false, message: "invalid Signature", signatureLog: signatureLog };

  const aaguid = convertAAGUID(attestationObject.authData.aaguid);
  const authrInfo = {
    fmt: attestationObject.fmt,
    aaguid: aaguid,
    publicKey: base64url.encode(publicKey),
    counter: attestationObject.authData.counter,
    credID: base64url.encode(attestationObject.authData.credID),
    cert: "",
  };

  return {
    verified: true,
    authrInfo: authrInfo,
    message: "OK",
    attestationObject: attestationObject,
    signatureLog: signatureLog,
  };
};

let convertAAGUID = (byteArray) => {
  if (byteArray.length == 18) byteArray = byteArray.slice(2);
  let aaguid = byteArray.toString("hex").toLowerCase();
  aaguid = aaguid.slice(0, 8) + "-" + aaguid.slice(8);
  aaguid = aaguid.slice(0, 13) + "-" + aaguid.slice(13);
  aaguid = aaguid.slice(0, 18) + "-" + aaguid.slice(18);
  aaguid = aaguid.slice(0, 23) + "-" + aaguid.slice(23);
  return aaguid;
};

/**
 * Validate android-safetynet attestation
 * @param  {Buffer} attestationObject    - ctapMakeCred buffer
 * @param  {String} clientDataHash      - hash
 * @return {Object}                     - parsed authenticatorData struct
 */
let androidSafetynetAttestation = (attestationObject, clientDataHash) => {
  //let authrDataStruct = parseMakeCredAuthData(attestationObject.authData);
  let publicKey = COSEECDHAtoPKCS(attestationObject.authData.COSEPublicKey);

  let ver = attestationObject.attStmt.ver;
  let response = attestationObject.attStmt.response.toString("utf-8");

  let jwsArray = response.split(".");
  if (jwsArray.length <= 2)
    return { verified: false, message: "invalid JWS attestation" };

  // STEP 1 - Get certificate
  let attestation = JSON.parse(base64url.decode(jwsArray[0]));
  let PEMCertificate = formatPEM(attestation.x5c[0]);

  // Compare hostname
  let cert = Certificate.fromPEM(PEMCertificate);
  let hostnameIsValid = false;
  for (let i = 0; i < cert.subject.attributes.length; i++) {
    if (
      cert.subject.attributes[i].shortName === "CN" &&
      cert.subject.attributes[i].value === "attest.android.com"
    )
      hostnameIsValid = true;
  }
  if (!hostnameIsValid) return { verified: false, message: "invalid Hostname" };

  // STEP 2 - Verify nonce
  let jws = JSON.parse(base64url.decode(jwsArray[1]));
  let nonce = crypto
    .createHash("sha256")
    .update(Buffer.concat([attestationObject.authData, clientDataHash]))
    .digest()
    .toString("base64");

  if (nonce != jws.nonce) return { verified: false, message: "invalid nonce" };

  // STEP 3 - Verify ctsProfileMatch = true
  if (jws.ctsProfileMatch !== true)
    return { verified: false, message: "invalid ctsProfileMatch" };

  let aaguid = attestationObject.authData.aaguid.toString("hex");
  let filename = saveCertificate(aaguid, PEMCertificate);

  let authrInfo = {
    fmt: attestationObject.fmt,
    aaguid: aaguid,
    publicKey: base64url.encode(publicKey),
    counter: attestationObject.authData.counter,
    credID: base64url.encode(attestationObject.authData.credID),
    cert: filename,
  };

  console.log("Attestation is valid");
  return {
    verified: true,
    authrInfo: authrInfo,
    message: "OK",
    attestationObject: attestationObject,
  };
};

/**
 * Takes an array of registered authenticators and find one specified by credID
 * @param  {String} credID        - base64url encoded credential
 * @param  {Array} authenticators - list of authenticators
 * @return {Object}               - found authenticator
 */
let findAuthr = (credID, authenticators) => {
  for (let authr of authenticators) {
    if (authr.credId === credID) return authr;
  }
  throw new Error(`Unknown authenticator with credID ${credID}!`);
};

/**
 * Converts decoded CBOR/Buffer values into plain JSON-safe values.
 * Maps become objects, Buffers become base64 strings.
 */
let toJsonSafe = (value) => {
  if (value instanceof Map)
    return Object.fromEntries(
      [...value].map(([k, v]) => [String(k), toJsonSafe(v)])
    );
  if (Buffer.isBuffer(value)) return value.toString("base64");
  if (Array.isArray(value)) return value.map(toJsonSafe);
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, toJsonSafe(v)])
    );
  return value;
};

/**
 * Decodes the authenticator extension outputs stored in authenticatorData
 * (present when the ED flag is set). Returns null if absent or unreadable.
 * @param  {Buffer} buffer - CBOR bytes starting at the extensions map
 * @return {Object|null}
 */
let decodeAuthrExtensions = (buffer) => {
  try {
    const values = cbor.decodeAllSync(buffer);
    return values.length > 0 ? toJsonSafe(values[values.length - 1]) : null;
  } catch (e) {
    return null;
  }
};

/**
 * Human-readable authenticatorData flags.
 * @param  {Number} flags
 * @return {Object}
 */
let describeFlags = (flags) => ({
  UP: !!(flags & 0x01), // user present
  UV: !!(flags & 0x04), // user verified
  BE: !!(flags & 0x08), // backup eligible (WebAuthn L3)
  BS: !!(flags & 0x10), // backup state (WebAuthn L3)
  AT: !!(flags & 0x40), // attested credential data included
  ED: !!(flags & 0x80), // extension data included
});

/**
 * Builds the registration information shown in the UI and stored with the credential:
 * client extension results, authenticator extension outputs (credProtect, minPinLength,
 * largeBlob, ...), flags and key curve.
 */
let buildRegistrationInfo = (webAuthnResponse, attestationObject) => {
  const authData = attestationObject.authData;
  // COSEPublicKey holds the COSE key followed by the extension map when ED is set
  const authrExtensions = describeFlags(authData.flags).ED
    ? decodeAuthrExtensions(authData.COSEPublicKey)
    : null;
  return {
    attestationFormat: attestationObject.fmt,
    keyAlgorithm: curveNameFromCose(authData.COSEPublicKey),
    flags: describeFlags(authData.flags),
    clientExtensionResults: toJsonSafe(
      webAuthnResponse.clientExtensionResults || {}
    ),
    authenticatorExtensions: authrExtensions,
  };
};

/**
 * Builds the authentication information (shown after login): client extension
 * results and authenticator extension outputs from authenticatorData.
 */
let buildAssertionInfo = (webAuthnResponse, authenticatorData) => {
  const flags = authenticatorData[32];
  const authrExtensions =
    flags & 0x80 ? decodeAuthrExtensions(authenticatorData.slice(37)) : null;
  return {
    flags: describeFlags(flags),
    clientExtensionResults: toJsonSafe(
      webAuthnResponse.clientExtensionResults || {}
    ),
    authenticatorExtensions: authrExtensions,
  };
};

/**
 * Parses AuthenticatorData from GetAssertion response
 * @param  {Buffer} buffer - Auth data buffer
 * @return {Object}        - parsed authenticatorData struct
 */
let parseGetAssertAuthData = (buffer) => {
  let rpIdHash = buffer.slice(0, 32);
  buffer = buffer.slice(32);
  let flagsBuf = buffer.slice(0, 1);
  buffer = buffer.slice(1);
  let flags = flagsBuf[0];
  let counterBuf = buffer.slice(0, 4);
  buffer = buffer.slice(4);
  let counter = counterBuf.readUInt32BE(0);

  return { rpIdHash, flagsBuf, flags, counter, counterBuf };
};

let verifyAuthenticatorAssertionResponse = (
  webAuthnResponse,
  authenticators
) => {
  let authr = findAuthr(webAuthnResponse.id, authenticators);
  let authenticatorData = base64url.toBuffer(
    webAuthnResponse.response.authenticatorData
  );

  let response = { verified: false };

  //*********************************************** */
  // Generic check

  let authrDataStruct = parseGetAssertAuthData(authenticatorData);
  let clientDataHash = hash(
    base64url.toBuffer(webAuthnResponse.response.clientDataJSON)
  );

  if (!(authrDataStruct.flags & U2F_USER_PRESENTED))
    throw new Error("User was NOT presented durring authentication!");

  let rawPublicKey = base64url.toBuffer(authr.publicKey);
  let publicKey = rawPublicKeyToPem(rawPublicKey);
  let signature = base64url.toBuffer(webAuthnResponse.response.signature);
  let signatureBase = Buffer.concat([
    authrDataStruct.rpIdHash,
    authrDataStruct.flagsBuf,
    authrDataStruct.counterBuf,
    clientDataHash,
  ]);

  response.verified = verifySignature(
    signature,
    signatureBase,
    publicKey,
    hashForRawKey(rawPublicKey)
  );
  if (!response.verified) response.message = "Invalid Signature";

  if (response.verified) {
    if (response.counter <= authr.counter)
      throw new Error("Authr counter did not increase!");
    authr.counter = authrDataStruct.counter;
    response.info = buildAssertionInfo(webAuthnResponse, authenticatorData);
  }

  return response;
};

module.exports = {
  selectKeyAlgs,
  selectAttestationFormats,
  buildRegistrationInfo,
  SUPPORTED_ATTESTATION_FORMATS,
  CRED_PROTECT_POLICIES,
  HINTS,
  randomBase64URLBuffer,
  authenticatorMakeCredential,
  authenticatorGetAssertion,
  verifyAuthenticatorAttestationResponse,
  verifyAuthenticatorAssertionResponse,
};
