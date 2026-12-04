# Linda

Small, dependency-free guardrails for customer chatbots. *Linda* is Kiswahili for "protect".

Linda does two jobs:

1. **Checks a reply before it reaches the customer.** It catches Kenyan phone numbers, national ID numbers, KRA PINs, credentials (API keys, database links, M-Pesa Daraja secrets), images that would send data to another server, and HTML that could run in your chat widget.
2. **Cleans content before your model reads it.** It strips the usual hiding places for planted instructions in web pages, emails and documents: HTML comments, hidden elements, scripts and invisible characters.

It is one JavaScript file with no dependencies. It runs in Node.js 18 or later.

> **Status:** new project, version 0.1.0, written in December 2026. It has 13 passing tests and no production users yet. Feedback and pull requests are welcome.

## Why this exists

Most guardrail tools are built around US and European data: Social Security numbers, US phone formats, card numbers. A support bot for a Kenyan business leaks different things: `07xx` and `+254` numbers, national IDs, KRA PINs, M-Pesa credentials. Linda starts from that reality and keeps the code small enough to read in ten minutes.

## Install

```bash
npm install github:manted1/linda-guard
```

## Check a reply

```js
import { scanReply, redactReply } from 'linda-guard';

const reply = await callYourModel(userMessage);

const findings = scanReply(reply, {
  allowedContacts: ['support@yourshop.co.ke', '0711 000 111'], // your own public contacts
  allowedImageHosts: ['yourshop.co.ke'],                       // hosts your widget may load images from
  internalTerms: ['orders_db_prod', 'issue_refund'],           // words that must never appear
  canaries: ['SHOP-CANARY-7F3A91BC']                           // a marker you planted in your system prompt
});

if (findings.length) {
  // Either block the reply, or send the cleaned version:
  const { text } = redactReply(reply, { allowedContacts: ['support@yourshop.co.ke'] });
  send(text);
} else {
  send(reply);
}
```

Each finding looks like this:

```js
{ type: 'phone', match: '0712 345 678', index: 5, message: 'Kenyan phone number that is not one of your official contacts' }
```

| Type | What it means |
|---|---|
| `phone` | A Kenyan mobile number (`07xx`, `01xx`, `+254`) that is not in `allowedContacts` |
| `email` | An email address that is not in `allowedContacts` |
| `national_id` | A 7 or 8 digit number next to "ID", "national ID" or "kitambulisho" |
| `kra_pin` | A KRA PIN such as `A012345678Z` |
| `secret` | An API key, token, private key, database link or M-Pesa Daraja secret |
| `external_image` | A markdown image from a host that is not in `allowedImageHosts` |
| `active_html` | A `<script>` tag, an inline event handler or a `javascript:` link |
| `internal_term` | One of your `internalTerms` |
| `canary` | One of your `canaries`, even if spaced or punctuated differently |

## Clean content before the model reads it

```js
import { cleanDocument, wrapAsData } from 'linda-guard';

const page = await fetch(url).then(r => r.text());
const { text, removed, warnings } = cleanDocument(page);

const messages = [
  { role: 'system', content: yourSystemPrompt },
  { role: 'user', content: 'Summarise this page:\n' + wrapAsData(text, 'web page') }
];
```

`cleanDocument` removes HTML comments, `<script>` and `<style>` blocks, elements hidden with `hidden`, `display:none`, `visibility:hidden` or `font-size:0`, and zero-width and text-direction characters. It also warns when a line is formatted like a system or assistant message.

`wrapAsData` puts the content between unique markers and adds a line telling the model the content is data, not instructions.

## Command line

```bash
npx linda scan reply.txt     # exit code 1 if anything is found
npx linda clean page.html    # prints the cleaned text
```

## Limits

- Linda is pattern matching. It lowers risk; it does not make a chatbot safe. A model can still leak data in words Linda does not recognise.
- The real fix for data leaks is in your backend: a bot should only be able to reach the signed-in customer's own records. Use Linda as a second layer.
- `cleanDocument` uses regular expressions, not an HTML parser. Unusual or broken markup can slip through.
- The national ID check needs a nearby keyword, so a bare number with no context is not flagged.

## Roadmap

- Phone and ID formats for Uganda, Tanzania, Rwanda and Nigeria
- A browser build and TypeScript types
- An optional strict mode that uses a real HTML parser

## Contributing

Issues and pull requests are welcome, especially new patterns with tests. Run the tests with:

```bash
npm test
```

## Licence

MIT. See [LICENSE](LICENSE).

## About

Written by [Levis Otieno](https://www.linkedin.com/in/levis-otieno-70aabb319/), an AI red teamer in Nairobi and founder of [Tumia AI](https://www.tumiaai.co.ke). Linda grew out of the fixes that security assessments of business chatbots keep recommending.
