const express = require('express');
const path = require('path');
const verifyHandler = require('./api/verify-emails');

const app = express();
const PORT = 3001;

app.use(express.json());
app.use(express.static(path.join(__dirname)));

// API route
app.post('/api/verify-emails', (req, res) => verifyHandler(req, res));

app.listen(PORT, () => {
  console.log(`Email Verifier running at http://localhost:${PORT}/email-verifier.html`);
});
