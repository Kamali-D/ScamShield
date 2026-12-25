SCAMSHIELD - UPDATED VS CODE PROJECT

WHAT'S INCLUDED
- Express.js backend
- Signup, login with email or generated User ID, logout
- Forgot-password email OTP (requires SMTP setup)
- Dark responsive UI
- Message risk-awareness scanner with reasons
- QR image upload and QR content decoding
- QR URL / UPI ID / text risk-awareness indicators and explanations

RUN
1. Open this folder in VS Code.
2. Open Terminal in the project root (same folder as package.json).
3. Run: npm install
4. Copy .env.example to .env:
   PowerShell: Copy-Item .env.example .env
5. For real OTP, fill SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS and MAIL_FROM in .env.
6. Run: npm start
7. Open http://localhost:3000

QR LIBRARY
The dashboard loads jsQR from jsDelivr CDN, so QR decoding requires an internet connection.
The QR is decoded locally in the browser. The app does not open scanned links.

IMPORTANT LIMITATIONS
This is a learning/demo project, not a production banking security tool.
Risk scores are heuristic awareness indicators, not verified fraud probabilities.
A QR code cannot be certified safe by this app. Always verify the recipient and payment details in your official bank/UPI app before paying.
The JSON user store and default in-memory session store are for local learning only, not public deployment.
Do not use real banking credentials or sensitive personal information in this demo.
Never publish your .env file or SMTP App Password.
