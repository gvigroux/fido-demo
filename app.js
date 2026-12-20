const express = require("express");
const bodyParser = require("body-parser");
//const cookieSession = require('cookie-session');
//const cookieParser  = require('cookie-parser');
const session = require("express-session");

const http = require("http");
const https = require("https");
const fs = require("fs");
const urllib = require("url");
const path = require("path");
const crypto = require("crypto");
const config = require("./config.json");
const defaultroutes = require("./routes/default");
const webuathnauth = require("./routes/webauthn.js");
const credential = require("./routes/credential.js");
const admin = require("./routes/admin.js");
const mds = require("./routes/mds.js");
const pinRules = require("./routes/pin-rules.js");

const app = express();

// view engine setup
app.engine("pug", require("pug").__express);
app.set("views", path.join(__dirname, "views"));
app.set("view engine", "pug");
app.locals.ecCurves = config.ecCurves || ["P-256", "P-384", "P-521"];
app.locals.pqcAlgs = config.pqcAlgs || ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

// Public PIN rules page: mounted before the session so that it sets no cookie
app.use("/pin-rules", pinRules);

app.use(bodyParser.json());

/* ----- session ----- */
/*app.use(cookieSession({
  name: 'session',
  keys: [crypto.randomBytes(32).toString('hex')],
  // Cookie Options
  maxAge: 24 * 60 * 60 * 1000 // 24 hours
}))
app.use(cookieParser())
*/

app.use(
  session({
    secret: crypto.randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: true,
  })
);

app.use("/", defaultroutes);
app.use("/webauthn", webuathnauth);
app.use("/admin", admin);
app.use("/mds", mds);
app.use("/credential", credential);

/* ----- serve static ----- */
app.use(express.static(path.join(__dirname, "static")));
app.use(express.static(path.join(__dirname, "bower_components")));

/* ----- HTTP ----- */
const httpPort = config.httpPort || 80;
http.createServer(app).listen(httpPort, () => {
  console.log(`HTTP  listening on port ${httpPort}`);
});

/* ----- HTTPS (self-signed cert, 30 years) ----- */
const httpsPort = config.httpsPort || 443;
const sslDir = path.join(__dirname, "ssl");
const httpsOptions = {
  pfx: fs.readFileSync(path.join(sslDir, "server.pfx")),
  passphrase: "",
};
https.createServer(httpsOptions, app).listen(httpsPort, () => {
  console.log(`HTTPS listening on port ${httpsPort}`);
});

module.exports = app;
