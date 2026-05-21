const express = require('express');
var cors = require('cors');
const helmet = require('helmet');
const csrf = require('csurf');
const port = 4000;

const app = express();
const stolenData = [];
let maliciousLink = '';

app.use(helmet());
app.use(cors({
  origin: ['https://trusted-app.example.com'],  // replace with actual trusted origin(s)
  methods: ['GET', 'POST'],
  credentials: true
}));

const csrfProtection = csrf({ cookie: { httpOnly: true, sameSite: 'strict' } });
app.use(csrfProtection);

app.set('views', './views');
app.set('view engine', 'ejs');

app.use(express.static('public'));

app.get('/', function(req, res) {
  res.render('index');
});

app.listen(port, () => console.log(`Attacker server listening at localhost:${port}`));