=== Lynbro Antispam Guard ===
Contributors: lynbro
Tags: antispam, spam protection, honeypot, turnstile, comment spam
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.4.8
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Stop comment, login and form spam with checks that run on your own server. No account, no subscription, and every block explained.

== Description ==

Lynbro Antispam Guard protects your comments, your login screen and your contact forms
with a set of checks that all run on your own site. There is no account to
create, no API key to paste and nothing to pay for — and no submission is sent
to anyone else for a verdict.

Every submission is scored. Each check that fires adds points, and you decide
what the points mean: reach the first threshold and the submission is held for
you to look at, reach the second and it is refused. The log then tells you, in a
sentence, exactly which check fired and what was sent — and one click puts a
wrongly-stopped message back and remembers the sender so it does not happen
twice.

That last part is the whole point. Every anti-spam tool makes mistakes. The ones
that cost you customers are the ones that make mistakes invisibly.

**Held messages are kept for you**

When a contact form message is held, the form plugin treats it as spam and
sends you nothing. Lynbro Antispam Guard keeps the message — every field with its
name, up to 5,000 characters — and the log opens it for you. One click sends it to your own inbox
with the sender as the reply-to address, so answering is one more click in your
mail program; another opens a reply straight away. A small counter next to
**Anti-Spam** in the menu tells you how many held messages arrived since you
last looked, the same way WordPress counts comments waiting for you. No nag
banners, no e-mails you did not ask for.

**Your regulars are not stopped**

Someone who already has an approved comment on your site starts their next one
a few points in credit, so a browser that blocks our script does not send a
regular reader to moderation. It is credit, not a pass: a filled-in hidden field
still holds the comment.

Source code and issue tracker on GitHub:
https://github.com/andrey-tut/lynbro-antispam-guard

**The checks**

* **Hidden field** — a field real visitors never see. Only a script fills it in.
* **Form token** — signed by your site and fetched when the page loads, so a
  script that posts straight to your form endpoint arrives without one.
* **Speed** — the clock starts when your server issued the token, not when the
  browser claims it did, so the timing cannot be faked.
* **Links** — a message stuffed with links is scored accordingly.
* **Blocked words** — your own list of words and phrases, matched anywhere in
  the text.
* **Throwaway e-mail** — a bundled list of disposable-mail domains, checked on
  your own server.
* **Markup** — script and embed tags in a plain message field.
* **Alphabet** — optional, off by default: flag writing in an alphabet your site
  never hears from. Right for a single-market shop, wrong for a multilingual one.
* **Repeats** — the same text arriving over and over inside a window you
  choose. Counted from the third identical message, so a visitor who presses
  send twice is never stopped for it.
* **Volume** — many submissions from one address in a short time.
* **Browser** — requests that send no browser identification, or one too short to come from a real browser.
* **Allow and deny lists** — an address, a whole domain written as
  @example.com, an IP address or a CIDR range.

**Where it guards**

Comments, log in, registration, lost password, and the contact form plugins you
already have: Contact Form 7, WPForms, Forminator, Fluent Forms, Formidable
Forms, Ninja Forms and Elementor forms. On WooCommerce it guards registration,
log in and lost password.

WooCommerce checkout is deliberately never guarded. A shopper who has filled a
cart and reached for their card is not the risk worth taking — a false positive
there costs a sale.

**A challenge provider, if you want one**

Optional and off by default. Everything above works without it. If you want a
second opinion, choose one of Cloudflare Turnstile, Google reCAPTCHA v3 or
hCaptcha and enter the keys from your own account with it, so the only party
involved is the one you signed up with yourself. Only one provider is active at
a time, and each form gets exactly one widget.

"Save and test keys" asks the provider straight away whether it accepts your
secret key, and says in plain words what is wrong if it does not. If the
provider is down, or rejects your keys, visitors are not refused for it: the
submission is scored on the local checks alone and the problem is listed on the
settings screen.

**No limits**

There are no page-view caps, no monthly quotas and no "contact us for volume".
Every check runs on every submission, on every site, for as long as you have the
plugin installed.

== External Services ==

The spam checks themselves make no external requests: no submission is sent to
any outside service for a verdict. A challenge provider is contacted only if you
choose one and enter your own keys for it — none is chosen by default, and only
the one you choose is ever contacted. The shared Lynbro "Our plugins" screen
makes one request to WordPress.org, described at the end of this section.

**Cloudflare Turnstile** (only when you choose it)

* What it is: a CAPTCHA alternative from Cloudflare that verifies a visitor is
  not a script.
* What is sent, and when: when a guarded form comes near the screen, is used
  or is sent (or with every page, if you choose that under "Load the widget"),
  the visitor's browser loads the widget from `challenges.cloudflare.com`. When the form is
  submitted, your server sends the challenge response token, your Turnstile
  secret key and the visitor's IP address to
  `https://challenges.cloudflare.com/turnstile/v0/siteverify` to ask whether the
  challenge was passed. Nothing else from the submission is sent.
* Terms of service: https://www.cloudflare.com/website-terms/
* Privacy policy: https://www.cloudflare.com/privacypolicy/

**Google reCAPTCHA v3** (only when you choose it)

* What it is: a service from Google that scores how likely a visit is to come
  from a person, without showing a puzzle.
* What is sent, and when: on pages with a guarded form, once the form comes near
  the screen, is used or is sent (or with every page, if you choose that), the
  visitor's browser loads `https://www.google.com/recaptcha/api.js` and asks Google for a score
  token. When the form is submitted, your server sends that token, your
  reCAPTCHA secret key and the visitor's IP address to
  `https://www.google.com/recaptcha/api/siteverify`. Nothing else from the
  submission is sent.
* Terms of service: https://policies.google.com/terms
* Privacy policy: https://policies.google.com/privacy

**hCaptcha** (only when you choose it)

* What it is: a challenge service from Intuition Machines that verifies a
  visitor is not a script.
* What is sent, and when: when a guarded form is displayed, the visitor's
  browser loads the widget from `js.hcaptcha.com`. When the form is submitted,
  your server sends the challenge response token, your hCaptcha secret key, your
  site key and the visitor's IP address to `https://api.hcaptcha.com/siteverify`.
  Nothing else from the submission is sent.
* Terms of service: https://www.hcaptcha.com/terms
* Privacy policy: https://www.hcaptcha.com/privacy

No other service is contacted. The disposable-domain list ships inside the
plugin and is read from disk.

**WordPress.org plugin directory (the shared Lynbro "Our plugins" screen).**
Apart from the above, one request goes to WordPress.org, from every Lynbro plugin
alike: when an administrator who may install plugins opens Lynbro → Our plugins,
the screen asks the WordPress.org Plugin Directory API
(https://api.wordpress.org/plugins/info/1.2/) which Lynbro plugins are listed,
through WordPress core's own `plugins_api()` — the same call the Plugins → Add New
screen makes.

* **What is sent:** the query (plugins by the author "lynbro"), plus what WordPress
  core adds to every request to WordPress.org: your WordPress version, the admin
  language and, in the User-Agent, your site address. Nothing about your visitors,
  users or content.
* **When:** only on that screen, at most once a day (the answer is cached for a day;
  after a failed request, an hour). No other screen and no visitor request triggers it.
* Installing a suggested plugin uses WordPress core's own installer, which downloads
  the plugin from downloads.wordpress.org — only when you click "Install now".
* WordPress.org [Terms of Service](https://wordpress.org/about/terms-of-service/) ·
  [Privacy Policy](https://wordpress.org/about/privacy/)

== Privacy ==

The plugin stores a log of checked submissions in a table on your own database:
the time, where the submission came from, the sender's name and e-mail if the
form had them, the message (up to 5,000 characters; fields named like a
password or card number are never stored), the verdict and the reasons. The
sender's IP address is stored too, which you can switch off in the settings —
the volume check and allow-listing by address need it.

Log entries are deleted automatically after the number of days you set (30 by
default), and you can empty the log yourself at any time. Deleting the plugin
removes the table and every setting.

The plugin works with the WordPress privacy tools: Tools → Export Personal Data
includes a person's log entries, Tools → Erase Personal Data deletes them, and
Settings → Privacy → Policy Guide offers a paragraph describing what is stored,
for you to check and adapt. An address on your own allow or deny list is kept
there on erasure, and the eraser says so.

== Installation ==

1. Install and activate the plugin.
2. Open **Lynbro → Anti-Spam**. The defaults are already sensible; nothing has
   to be configured.
3. Come back to **Anti-Spam log** after a few days to see what has been stopped
   and whether anything was stopped that should not have been.

== Frequently Asked Questions ==

= Does it need an account or an API key? =

No. Every check runs on your own server. A challenge provider (Cloudflare
Turnstile, Google reCAPTCHA v3 or hCaptcha) is the one optional extra, and it
uses your own keys.

= Will it block real customers? =

The defaults are deliberately forgiving. A visitor who types slowly, or whose
browser blocks our script, is held rather than refused. Someone who presses send
twice because nothing confirmed the first attempt is not stopped at all. Signing
in, registering an account and asking for a new password are only ever refused
outright, never held — there is nowhere to hold a sign-up the way a comment
waits in moderation, and locking a real person out of an account is the worse
mistake. Whenever something is held or refused you see it in the log with the
reason, and one click puts it back and adds the sender to your allow list.

= Does it work behind a cache or a CDN? =

Yes. The page markup contains no timestamp and no per-visitor value — the token
is fetched separately when the page loads, so the same cached HTML works for
everybody.

= What if a visitor has JavaScript switched off? =

Their submission scores as "no token", which by default holds it for review
rather than refusing it, and never blocks them from signing in or registering.
You can change the weight, or switch the check off, in the settings.

If your site's REST API is unreachable — some security plugins close it to
visitors — every submission arrives without a token. The overview screen says so
in plain words when it sees that happening, so you find out from the plugin
rather than from a customer who never heard back.

= Does it work with my form plugin? =

Contact Form 7, WPForms, Forminator, Fluent Forms, Formidable Forms, Ninja Forms
and Elementor forms are supported out of the box. For anything else — Gravity
Forms included — call `lynbro_antispam_fields()` in the form and
`lynbro_antispam_guard()` when it is submitted. The challenge widget comes with
the fields; calling them twice in the same form still shows a single widget.

Ninja Forms builds its form in the browser and sends it as data rather than as
a form, so there the local checks run and the challenge widget is not shown.

= A contact form message was held. Where is it? =

In **Anti-Spam → Log** (every field with its name, up to 5,000 characters). "Send to my inbox" e-mails it to you
with the sender as the reply-to address; "Reply by e-mail" starts an answer
straight away; "Not spam" adds the sender to your allow list so it does not
happen again. The counter next to Anti-Spam in the menu shows how many held
messages arrived since you last opened the log.

= Does it stop password guessing? =

No — and it does not try. On the log in screen it looks at a sign-in only after
the password has been checked, and an administrator who signs in correctly is
never held. Counting wrong passwords and locking out the guesser is the job of a
login limiter such as Lynbro Login Guard, which runs before the password is
checked.

= I am locked out, or a form stopped working. How do I switch it off? =

Add `define( 'LYNBRO_ANTISPAM_DISABLE', true );` to `wp-config.php`. Nothing is
guarded, no field is added to any form and nothing is logged until you remove
the line; your settings and log stay as they are. The plugin's own screens say
that it is switched off.

= What happens if the challenge provider is unreachable? =

The submission is scored on the local checks alone, as if no provider were
chosen, and the outage is listed on the settings screen. An outage at a third
party must not close the contact form of a site that never asked to depend on
them. The same goes for keys the provider does not accept.

= reCAPTCHA stops real visitors. What can I do? =

Lower the score threshold in the settings (0.5 is Google's own suggestion) or
lower the points a failed challenge adds. The log shows the score each refused
visit got.

== Screenshots ==

1. The overview: what has been stopped, and which checks are doing the work.
2. The log: every stopped submission with the reason, the held message (up to 5,000 characters), and "Not spam", "Send to my inbox" and "Reply by e-mail".
3. Settings: where to guard — every form plugin it knows — and credit for commenters you approved before.
4. An optional challenge provider on your own keys: Cloudflare Turnstile, Google reCAPTCHA v3 or hCaptcha, with a key test.

== Changelog ==

= 0.4.8 =
* Better Ukrainian and Russian translation: every string was checked a second time by a native-language review against the WordPress.org glossary for the language — Russian loan-words and literal phrasing replaced, plural forms checked, the same terms used throughout.
* On a phone, wide lists in the plugin screens show each row as a card with labels, so nothing hides past the edge of the screen.

= 0.4.7 =
* The log is readable on a phone: each entry is a card with the verdict, the reasons and "Send to my inbox" on screen, so you no longer have to scroll sideways.
* The readme now says that the Browser check also counts a browser identification too short to be real, as the plugin has always done.

= 0.4.6 =
* Danish and Ukrainian translations ship with the plugin, so the settings and messages appear in Danish or Ukrainian right away. They are used until a WordPress.org language pack for that language exists.

= 0.4.5 =
* Move from Simple Cloudflare Turnstile: its switches only ever turn protection on. A form where it showed no challenge keeps our local checks; its "skip signed-in users" switch (challenge only) no longer turns on "Skip visitors who are signed in" (all checks); Gravity Forms, Jetpack, Kadence and SureForms forms are listed as not protected instead of being counted under Contact forms.
* Readme: held messages are kept up to 5,000 characters, said the same way everywhere.

= 0.4.4 =
* A form sent before the challenge answered no longer waits the full 8 seconds when the answer cannot come: if the provider's script is blocked (an ad blocker, a network filter) or the widget reports an error or an unsupported browser, the form goes at once and the server decides on its local checks, as it does without an answer.

= 0.4.3 =
* Faster pages: antispam.js loads deferred, and its tiny stylesheet can be printed inline by WordPress instead of as a render-blocking file.

= 0.4.2 =
* Faster pages: the challenge provider's script (about 200 KB for Turnstile) now loads only when a guarded form comes near the screen, is touched or is sent, and async — not with every page. A form sent before its answer is ready waits for it (up to 8 seconds) and is then sent the normal way, so AJAX form plugins see one ordinary submit. New setting "Load the widget": when needed (default) or with every page.

= 0.4.1 =
* Plugin Check: the Cloudflare Turnstile and Google reCAPTCHA script addresses are marked as the services' own scripts (they only load when you turn a challenge on, see External Services). No change in behaviour.

= 0.4.0 =
* Sign-in never locks anyone out because a challenge widget did not answer. On log in, registration and lost password, a missing widget answer counts like a missing form token, and a failed challenge counts a new, lower "sign-in" score (6, below "Refuse at") — it refuses only together with another sign such as a filled hidden field. Before, a widget that stopped issuing answers refused every non-administrator.
* Sign-ins that were sent within seconds by a password manager are no longer counted as "too fast".
* Choose which roles are not checked after a correct password: administrator always; shop manager, editor and the Amelia staff roles by default.
* Warning on the overview and in Site Health when the widget stops answering on the sign-in page (more than 5 an hour and over half of all sign-ins). The challenge is never switched off by itself.
* Move from Simple Cloudflare Turnstile: keys, theme, size, language, the forms it protected and its allow lists, shown as a table before you apply them. An invalid widget size is replaced by "normal".
* Contact Form 7 forms that still carry the [cf7-simple-turnstile] tag no longer show it as text once that plugin is off.
* New: a list of browser names (for example an uptime monitor) that skip the challenge only; widget size and language settings; the wp-config switch LYNBRO_ANTISPAM_DISABLE is explained next to the challenge settings.

= 0.3.2 =
* Readme: External Services now names the one WordPress.org request the shared "Our plugins" screen makes — what is sent, when, and the WordPress.org terms and privacy policy.
* The plugin names and descriptions on "Our plugins" and in the suggestions are translatable.
* Links on Lynbro screens use the darker brand green, which meets WCAG AA contrast on the admin background.

= 0.3.1 =
* Shared Lynbro admin 1.1.0: after two weeks of use and a first success (for example settings saved), this plugin's own screen asks once, politely and without stars, whether it is doing its job. Answers are per user: "Maybe later" or "Don't ask again", and only one Lynbro plugin asks in any 30 days.
* A small "Suggested for this site" block under the plugin's main screen lists Lynbro plugins that fit what the site already uses (WooCommerce, forms, a Danish setup …), with the reason. It can be hidden; nothing installs on its own, and the block makes no request of its own.
* Tab labels on Lynbro screens meet WCAG AA contrast.
* Lynbro admin screens now read the plugin's bundled translations (languages/) when WordPress has no language pack for it, so a Danish admin sees Danish instead of English.

= 0.3.0 =
* Held contact-form messages are kept (every field with its name, up to 5,000 characters) and open in the log; "Send to my inbox" e-mails one to you with the sender as reply-to, and "Reply by e-mail" starts an answer.
* A counter next to Anti-Spam in the menu shows held form messages that arrived since you last opened the log.
* Commenters with an approved comment start with a few points of credit (setting, on by default).
* Formidable Forms and Ninja Forms are guarded.
* Download the log, as filtered, as a CSV file.
* WordPress privacy tools: personal data export and erasure for the log, and suggested privacy policy text.
* `LYNBRO_ANTISPAM_DISABLE` in wp-config.php switches every guard off without deactivating.
* Fields named like a password or card number are never written to the log.
* The log table scrolls inside its own box on a phone.
* The daily log clean-up is scheduled on activation too, not only on the next visit to the dashboard.

= 0.2.1 =
* Code style: WordPress Coding Standards (WordPress-Extra) report 0 errors; formatting only, plus the sub-domain lookup loop no longer recounts its list on every pass. No change in behaviour.

= 0.2.0 =
* Choose a challenge provider: Cloudflare Turnstile, Google reCAPTCHA v3 (with a
  score threshold and action name) or hCaptcha, on your own keys.
* "Save and test keys" tells you straight away whether the provider accepts
  your secret key, and what is wrong if it does not.
* If the provider is down or rejects your keys, visitors are scored on the local
  checks only, and the problem is listed in the settings.
* One widget per form, even when the fields are added twice.
* Fixed: the Turnstile widget did not appear on forms.
* Sites that used Turnstile in 0.1.0 keep it on with the same keys.

= 0.1.0 =
* First release.
* Local scoring engine with twelve independent checks and two thresholds.
* Log of every stopped submission with the reason, and one-click release.
* Guards comments, log in, registration, lost password, Contact Form 7,
  WPForms, Forminator, Fluent Forms, Elementor forms and WooCommerce account
  forms.
* Optional Cloudflare Turnstile on your own keys.

== Upgrade Notice ==

= 0.4.2 =
The challenge widget loads only when a form is used: faster pages, same protection.

= 0.4.0 =
Sign-in no longer refuses people when the challenge widget fails to answer. Recommended for every site using Turnstile, reCAPTCHA or hCaptcha on the login form.

= 0.3.0 =
Held contact-form messages are kept (up to 5,000 characters) and can be sent to your inbox; Formidable Forms and Ninja Forms; privacy export and erasure. Settings carry over.

= 0.2.0 =
Adds Google reCAPTCHA v3 and hCaptcha next to Turnstile, a key test, and a fix for the Turnstile widget not showing. Turnstile settings carry over.

= 0.1.0 =
First release.
