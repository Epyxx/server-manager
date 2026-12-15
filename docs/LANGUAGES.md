# Languages

The interface is written in English. Other languages are plain dictionaries that map the English text to a translation, so there is
no build step and no change to the page code. The browser's language picks the default, the language picker (login screen and
sidebar footer) overrides it and is remembered in the browser.

German is included in `app/static/locales/de.js`.

## Adding a language

1. Copy `app/static/locales/de.js` to `app/static/locales/<code>.js` (for example `fr.js`).
2. Change the first line to `registerLocale('fr', 'Français', 'fr-FR', {` (code, name in the picker, locale tag for dates and numbers).
3. Replace the values. The files in that folder are served together as `/locales.js`, so a restart is not needed, just a reload.

Server-side texts (alert mails, command line output) are not translated.

## How matching works

* **Exact text.** The key is the whole text of an element, attribute (`placeholder`, `title`, `aria-label`) or button. Whitespace is
  collapsed and the surrounding spaces are ignored.
* **Patterns.** `{}` stands for any text. `'{} months ago': 'vor {} Monaten'`. With several placeholders, `{1}`, `{2}` in the
  value pick them by position when the order changes: `'Ban the IP {} in the jail {}?': 'IP {1} im Jail {2} sperren?'`.
* **Markup.** An element that only contains inline tags (`<b>`, `<span>`, `<code>`, `<br>`...) is matched as HTML, so a key can
  contain those tags. Text in `<code>`, `<pre>`, `<textarea>` and log views is never translated.
* **Fragments.** Texts that the page glues together from several parts are translated piece by piece, longest match first. Keys
  with a leading or trailing space (`' days'`) are meant for this.

Anything without a translation is shown in English. In the browser console, `i18nMissing()` lists the texts seen so far that have no
translation and `i18nMixed()` the markup blocks that fell back to piece-wise translation, which is the place to add a whole-sentence
entry when the word order differs.

## From a plugin

Call `addTranslations('de', { ... })` in the plugin's `page.js`. It merges into the existing dictionary.
