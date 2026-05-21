require('dotenv').config();
if (!process.env.JWT_SECRET) { console.error('FATAL: JWT_SECRET environment variable is not set'); process.exit(1); }
if (!process.env.CSRF_SECRET) { console.error('FATAL: CSRF_SECRET environment variable is not set'); process.exit(1); }

const fs = require("fs")

const express = require("express");
const bodyParser = require("body-parser");
const cookieParser = require('cookie-parser')
const jwt = require("jsonwebtoken");

const app = express();


app.set('views', './templates');
app.set('view engine', 'ejs');
app.use(express.static('public'));

app.use(bodyParser.urlencoded({ extended: true }))
app.use(bodyParser.json())
app.use(cookieParser())
const { doubleCsrf } = require('csrf-csrf');
const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET,
  cookieName: 'x-csrf-token',
  cookieOptions: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' }
});
app.use(doubleCsrfProtection);
app.use((req, res, next) => { res.locals.csrfToken = generateToken(req, res); next(); });


const port = 9000;
let reviews = [];


//var privateKEY = fs.readFileSync('./private.ec.key', 'utf8');
//var publicKEY = fs.readFileSync('./public.pem', 'utf8');

//remove session
//dac cookie dopiero jak kliknac w valid session
//dodac falge z sesja okok

app.get('/', function (req, res) {
  res.render('index', {
    reviews
  });
});
//auth token jwt jesli git to wstaw recke
app.post('/reviews', validateToken, function (req, res) {
  const data1 = decodeToken(req);
  if (!data1) return res.sendStatus(403);
  //console.log(req.body.newReview);
  reviews.push({ username: data1.user, review: req.body.newReview });
  res.send("Added new comment")
  //console.log(reviews);
});

  //console.log(reviews);
});

app.get('/session/jwt/cookie', function (req, res) {
  const token = jwt.sign({ user: 'Alice' }, process.env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '15m' })

  res.cookie('authcookie', token, { maxAge: 900000, httpOnly: true })
  res.redirect('/');
});

app.get('/session/jwt/storage', function (req, res) {
  const token = jwt.sign({ user: 'Alice' }, process.env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '15m' })

  res.json({ 'token': token })
});
//to do decode,  logowanie (?)
function validateToken(req, res, next) {
  let token = req.cookies.authcookie
  if (token == "empty") {
    const authHeader = req.headers["authorization"]
    token = authHeader.split(" ")[1]
  }
  jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] }, (err, data) => {
    if (err || !data) {
      return res.sendStatus(403);
    }
    if (data.user) {
      req.user = data.user;
      next();
    } else {
      res.sendStatus(403);
    }
  });

}
function decodeToken(req) {
  let token = req.cookies.authcookie;
  if (token === 'empty') {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return null;
    token = authHeader.split(' ')[1];
  }
  try {
    return jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  } catch (err) {
    return null;
  }
}


app.listen(port, () => console.log(`The server is listening at http://localhost:${port}`));
