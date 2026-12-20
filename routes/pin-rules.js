const express   = require('express');
const router    = express.Router();
const pinPolicy = require('../class/pin-policy');

const S = pinPolicy.STRINGS;

// PIN rules of a security key (target of the CTAP pinComplexityPolicyURL).
// Public page: no session, no login. The query string is decoded and checked
// server-side; the view only displays the result (Pug escapes everything).
router.get('/', (request, response) => {
    const base = { title: S.page.title, S: S };
    const result = pinPolicy.decode(request.query);

    if (result.builder)
        return response.render('pin-rules', Object.assign(base, { mode: 'builder' }));

    if (result.errors.length)
        return response.status(400).render('pin-rules', Object.assign(base, { mode: 'error', errors: result.errors }));

    response.render('pin-rules', Object.assign(base, {
        mode: 'rules',
        rules: pinPolicy.describe(result.policy),
        // technical details only on request (tech=1)
        tech: result.tech ? pinPolicy.technicalRows(result.policy) : null,
        policy: result.policy,
    }));
})

module.exports = router;
