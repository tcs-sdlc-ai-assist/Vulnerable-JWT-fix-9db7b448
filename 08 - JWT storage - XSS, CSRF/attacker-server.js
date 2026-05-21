const express = require('express');
var cors = require('cors');
const csurf = require('csurf');
const port = 4000;

const app = express();
const stolenData = [];
let maliciousLink = '';

const allowedOrigins = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : [];
app.use(cors({
  origin: function(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true
}));

app.set('views', './views');
app.set('view engine', 'ejs');

app.use(express.static('public'));

const csrfProtection = csurf({ cookie: { sameSite: 'strict', secure: true } });
app.use(csrfProtection);

app.use(function(req, res, next) {
  res.setHeader('Content-Security-Policy', "default-src 'self'");
  next();
});

app.get('/', function(req, res) {
  res.render('index');
});

app.listen(port, () => console.log(`Attacker server listening at localhost:${port}`));