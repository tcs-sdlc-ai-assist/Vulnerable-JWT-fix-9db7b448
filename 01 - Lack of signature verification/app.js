var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
var app = express()
const test_user = { user: process.env.APP_TEST_USER, passwordHash: process.env.APP_TEST_PASSWORD_HASH }

const cookieParser = require('cookie-parser');
const { doubleCsrf } = require('csrf-csrf');
app.use(cookieParser());
app.use(express.json());
const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET,
  cookieName: '__Host-psifi.x-csrf-token',
  cookieOptions: { sameSite: 'strict', secure: true, httpOnly: true },
});
app.use(doubleCsrfProtection);
app.get('/csrf-token', (req, res) => res.json({ csrfToken: generateToken(req, res) }));

const privateKEY = process.env.JWT_PRIVATE_KEY
  ? Buffer.from(process.env.JWT_PRIVATE_KEY, 'base64').toString('utf8')
  : (() => { throw new Error('JWT_PRIVATE_KEY environment variable is not set'); })();
var publicKEY = fs.readFileSync(process.env.JWT_PUBLIC_KEY_PATH || './pubkey.pem', 'utf8');

function generateAccessTokenFromKey(sub) {
    return jwt.sign(sub, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function decodeToken(req, res, next) {
    const authHeader = req.headers["authorization"];
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(400).send("Token not present");
    }
    const token = authHeader.split(" ")[1];
    if (!token) return res.status(400).send("Token not present");
    try {
        var decoded = jwt.verify(token, publicKEY, { algorithms: ['RS256'] });
        req.user = decoded.sub;
        next();
    } catch (err) {
        return res.status(401).send("Invalid or expired token");
    }
}

app.post("/login", async (req, res) => {
    const bcrypt = require('bcrypt');
    const passwordMatch = test_user.passwordHash && await bcrypt.compare(req.body.password, test_user.passwordHash);
    if (test_user.user !== req.body.user || !passwordMatch) return res.status(404).send("Login Failed!");
    const accessToken = generateAccessTokenFromKey({ sub: req.body.user });
    res.json({ accessToken: accessToken });
});

app.get("/admin", decodeToken, (req, res) => {
    if (req.user === "admin") {
        res.send("Successfully accessed admin endpoint");
    } else {
        res.status(403).send("Access Forbidden");
    }
});

app.listen(5000, () => console.log("Server started http://localhost:5000"))