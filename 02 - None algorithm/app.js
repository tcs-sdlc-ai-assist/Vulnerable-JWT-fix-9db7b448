var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
const jose = require('node-jose');
var app = express()
const test_user = { user: process.env.TEST_USER, password: process.env.TEST_PASSWORD }

app.use(express.json())


const privateKEY = process.env.JWT_PRIVATE_KEY
  ? process.env.JWT_PRIVATE_KEY.replace(/\\n/g, '\n')
  : fs.readFileSync(process.env.JWT_PRIVATE_KEY_PATH || './privkey.pem', 'utf8');
if (!privateKEY) { console.error('FATAL: RSA private key not set'); process.exit(1); }
var publicKEY = fs.readFileSync('./pubkey.pem', 'utf8');

function generateAccessTokenFromKey(sub) {
    return jwt.sign(sub, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function validateTokenRS256(req, res, next) {
    //get token from request header
    const authHeader = req.headers["authorization"]
    if (!authHeader) return res.status(400).send("Authorization header not present")
    const token = authHeader.split(" ")[1]
    //the request header contains the token "Bearer <token>", split the string and use the second value in the split array
    if (token == null) res.sendStatus(400).send("Token not present")
    jwt.verify(token, publicKEY, { algorithms: ['RS256'] }, (err, user) => {
        if (err) {
            res.status(403).send("Token invalid")
        }
        else {
            req.user = user
            next()
        }
    })
}

app.post("/login", async (req, res) => {
    if (test_user.user !== req.body.user || test_user.password !== req.body.password) return res.status(404).send("Login Failed!")
    const accessToken = generateAccessTokenFromKey({ sub: req.body.user })
    res.json({ accessToken: accessToken })
});

app.get("/admin", validateTokenRS256, (req, res) => {
    if (!req.user) return res.status(403).send("Access Forbidden")
    if (req.user.sub === "admin") {
        res.send("Successfully accessed admin endpoint")
    } else {
        res.status(403).send("Access Forbidden")
    }
})

app.listen(5000, () => console.log("Server started http://localhost:5000"))