const Express = require('express');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const jose = require('node-jose');
const jwktopem = require('jwk-to-pem')
const axios = require('axios')
const app = new Express();

app.use(Express.json())

const ALLOWED_JKU_URLS = ["http://localhost:5001/jwks.json"];

app.get('/jwks.json', async (req, res) => {
  const ks = fs.readFileSync('keys.json')
  const keyStore = await jose.JWK.asKeyStore(ks.toString())
  res.send(keyStore.toJSON())
})

app.get('/token', async (req, res) => {
  const ks = fs.readFileSync('keys.json')
  const keyStore = await jose.JWK.asKeyStore(ks.toString())
  const [key] = keyStore.all({ use: 'sig' })

  const opt = { compact: true, jwk: key, fields: { typ: 'jwt', jku: "http://localhost:5001/jwks.json" } }
  const payload = JSON.stringify({
    exp: Math.floor((Date.now() + 24 * 60 * 60 * 1000) / 1000),
    iat: Math.floor(Date.now() / 1000),
    sub: 'test',

  })
  let token = await jose.JWS.createSign(opt, key)
    .update(payload)
    .final()
  token = token.toString('base64')
  res.send({ token })
})

app.get('/admin', validateToken, async (req, res) => {
  const authHeader = req.headers["authorization"]
  const token = authHeader.split(" ")[1]
  const ks = fs.readFileSync('keys.json')
  const keyStore = await jose.JWK.asKeyStore(ks.toString())
  const [key] = keyStore.all({ use: 'sig' })
  const publicKey = jwktopem(key.toJSON())
  const verified = jwt.verify(token, publicKey, { algorithms: ['RS256'] });
  if (verified.sub == 'admin') {
    res.send("Successfully accessed admin endpoint")
  }
  else {
    res.status(403).send("Access Forbidden")
  }
})

async function validateToken(req, res, next) {
  const authHeader = req.headers["authorization"]
  const token = authHeader.split(" ")[1]
  if (token == null) return res.sendStatus(400).send("Token not present")

  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64').toString())

  if (!header.jku || !ALLOWED_JKU_URLS.includes(header.jku)) {
    return res.status(401).send("Untrusted JKU URL")
  }

  const { data } = await axios.get(header.jku)
  const [firstKey] = data.keys
  const publicKey = jwktopem(firstKey)

  const key = await jose.JWK.asKey(publicKey, 'pem');
  const verifier = jose.JWS.createVerify(key);
  try {
    await verifier.verify(token);
  } catch (err) {
    return res.status(401).send("Invalid token signature")
  }
  next()
}

app.listen(5001, () => console.log("Server started http://localhost:5001"))