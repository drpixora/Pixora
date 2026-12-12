# Pixora server

Runs the Pixora storefront on your computer and sends real one-time login codes by SMS or email.

## Start it (3 steps)

1. Install Node.js 18 or newer from https://nodejs.org
2. In this folder, copy `.env.example` to `.env` and set `ADMIN_PASSCODE` to your own passcode.
3. Run `node server.js` and open http://localhost:3000

No `npm install` is needed. The server has no dependencies.

Staff access: type the secret phrase anywhere on the site (outside a text box), then enter the passcode from `.env`.

## Test mode (default)

With `SMS_PROVIDER=console` and `EMAIL_PROVIDER=console` nothing is sent. The code is printed in the terminal window where the server runs. Use this to try the site first.

## Real delivery

Set the provider in `.env`, add its keys, restart the server. Keys stay in `.env` only. Never share that file or commit it.

**Email with Resend** (easiest): create an account at resend.com, verify your sending domain, create an API key.
`EMAIL_PROVIDER=resend`, `RESEND_API_KEY=...`, `RESEND_FROM=Pixora <login@yourdomain.com>`

**SMS with Twilio**: `SMS_PROVIDER=twilio`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and either `TWILIO_MESSAGING_SERVICE_SID` or `TWILIO_FROM`. Sending to Indian numbers needs a registered sender and template under Indian rules, so check Twilio's India guidelines first.

**SMS with MSG91** (common in India): `SMS_PROVIDER=msg91`, `MSG91_AUTH_KEY`, `MSG91_TEMPLATE_ID`. You need a DLT-approved OTP template. The MSG91 adapter was written from partial documentation and has not been run against a live account. If MSG91 rejects a request, compare it with their current OTP API docs.

A phone number gets SMS and an email address gets email, so set up whichever you want to offer.

## What the server does

- Generates a 6-digit code per request, valid 5 minutes, 5 tries, 30 second resend wait, rate limited per contact and per IP.
- Stores only a hash of each code. The code is never returned to the browser.
- Keeps customers and sessions in `data/` (created on first run).
- Staff can view, edit and delete customers.

## Not done yet

Orders, products, coupons and categories are still saved in each visitor's own browser, and payment is a demo. For a live shop these need a database on the server. That is the next step.

When you put this on the internet, serve it over HTTPS and set `HOST`, `PUBLIC_URL` and `TRUST_PROXY` in `.env`.

## Test

With the server running: `node selftest.js http://localhost:3000` (test mode only; it reads the code from a log, so start with `node server.js > server.log` and run `LOG=server.log node selftest.js`).
