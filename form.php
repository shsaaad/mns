<?php
/**
 * Form handler for mukhinoordin.com
 * Handles the contact enquiry form and the two newsletter signup forms.
 *
 * Same-origin by design: the site's Content-Security-Policy sets
 * `form-action 'self'` and `connect-src 'self'`, so a third-party form
 * service would be blocked by the browser. This file must live in the
 * site root, next to index.html.
 *
 * ---------------------------------------------------------------------
 * EDIT THE FIVE SETTINGS BELOW, THEN UPLOAD. Nothing else needs changing.
 * ---------------------------------------------------------------------
 */
declare(strict_types=1);

// ====================== SETTINGS ======================

/** Where enquiries and signups are delivered. Separate several with commas. */
const MAIL_TO = 'mnsgold786@hotmail.com';

/**
 * The "From" address. This MUST be a mailbox on your own domain or mail
 * will be rejected or spam-filed. Create it in cPanel > Email Accounts.
 * Do NOT put the visitor's address here — that is what Reply-To is for.
 */
const MAIL_FROM = 'website@mukhinoordin.com';

/** Name shown as the sender. */
const SITE_NAME = 'Mukhi Noordin and Sons';

/**
 * Every domain the site answers on. Submissions posted from anywhere else
 * are rejected. The first entry is used for the no-JavaScript redirect.
 */
const SITE_HOSTS = ['mukhinoordin.com', 'mnsseafood.com'];

/** Optional: also append every submission to this file as a backup. '' = off. */
const LOG_FILE = '';

// =================== END OF SETTINGS ===================

const MIN_FILL_SECONDS   = 3;      // humans take longer than this to fill a form
const MAX_FORM_AGE       = 7200;   // 2 hours, then the page is considered stale
const RATE_LIMIT_SECONDS = 15;     // minimum gap between submissions from one IP
const MAX_FIELD_LEN      = 5000;

/** True if $host is one of our own domains (with or without the www. prefix). */
function hostAllowed(?string $host): bool
{
    if ($host === null || $host === '') {
        return false;
    }
    $host = strtolower($host);
    foreach (SITE_HOSTS as $allowed) {
        if ($host === $allowed || $host === 'www.' . $allowed) {
            return true;
        }
    }
    return false;
}

/** Reply as JSON and stop. */
function respond(bool $ok, string $message, int $status = 200): never
{
    $wantsJson = (
        (isset($_SERVER['HTTP_X_REQUESTED_WITH']) && strcasecmp($_SERVER['HTTP_X_REQUESTED_WITH'], 'fetch') === 0)
        || (isset($_SERVER['HTTP_ACCEPT']) && str_contains($_SERVER['HTTP_ACCEPT'], 'application/json'))
    );

    if ($wantsJson) {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['ok' => $ok, 'message' => $message], JSON_UNESCAPED_SLASHES);
        exit;
    }

    // No-JavaScript fallback: bounce back to the page that submitted.
    $back = $_SERVER['HTTP_REFERER'] ?? '/contact.html';
    $backHost = parse_url($back, PHP_URL_HOST) ?? '';
    if (!hostAllowed($backHost)) {
        $back = '/contact.html';
    }
    $back = strtok($back, '#');
    $back = strtok($back, '?');
    header('Location: ' . $back . '?' . ($ok ? 'sent=1' : 'error=1'), true, 303);
    exit;
}

/** Collapse whitespace, cap length, and strip anything that could forge a mail header. */
function clean(string $value, int $max = MAX_FIELD_LEN): string
{
    $value = str_replace(["\r", "\n", "\0"], ' ', $value);
    $value = trim(preg_replace('/[ \t]+/', ' ', $value) ?? '');
    if (function_exists('mb_substr')) {
        return mb_substr($value, 0, $max);
    }
    return substr($value, 0, $max);
}

/** Same as clean(), but keeps line breaks — for the message body only. */
function cleanMultiline(string $value, int $max = MAX_FIELD_LEN): string
{
    $value = str_replace(["\r\n", "\r", "\0"], ["\n", "\n", ''], $value);
    $value = trim($value);
    if (function_exists('mb_substr')) {
        return mb_substr($value, 0, $max);
    }
    return substr($value, 0, $max);
}

function clientIp(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
}

/** Crude per-IP throttle using a temp file. Fails open if the dir is unwritable. */
function rateLimited(): bool
{
    $dir = sys_get_temp_dir();
    if (!is_writable($dir)) {
        return false;
    }
    $file = $dir . '/mnform_' . sha1(clientIp());
    $now  = time();
    if (is_file($file) && ($now - (int) @filemtime($file)) < RATE_LIMIT_SECONDS) {
        return true;
    }
    @touch($file);
    return false;
}

// ---------------------------------------------------------------- guards

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(false, 'Method not allowed.', 405);
}

// Reject cross-site posts. Origin is sent on cross-origin POSTs; Referer covers the rest.
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '' && !hostAllowed(parse_url($origin, PHP_URL_HOST))) {
    respond(false, 'Request blocked.', 403);
}

// Honeypot: a real visitor never sees or fills this field.
if (clean((string) ($_POST['website'] ?? '')) !== '') {
    respond(true, 'Thanks — your message has been sent.'); // bots get a silent success
}

// Timing: instant submissions are automated; very old ones are stale pages.
$started = (int) ($_POST['t'] ?? 0);
if ($started > 0) {
    $elapsed = time() - (int) floor($started / 1000);
    if ($elapsed < MIN_FILL_SECONDS) {
        respond(true, 'Thanks — your message has been sent.');
    }
    if ($elapsed > MAX_FORM_AGE) {
        respond(false, 'This page has been open a while. Please reload and try again.', 422);
    }
}

if (rateLimited()) {
    respond(false, 'Please wait a moment before sending again.', 429);
}

// ---------------------------------------------------------------- input

$kind  = clean((string) ($_POST['form_type'] ?? 'contact'), 32);
$email = clean((string) ($_POST['email'] ?? ''), 254);

if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    respond(false, 'Please enter a valid email address.', 422);
}

if ($kind === 'subscribe') {
    $subject = 'Newsletter signup — ' . SITE_NAME;
    $body    = "New newsletter signup.\n\n"
             . "Email : {$email}\n";
} else {
    $kind    = 'contact';
    $name    = clean((string) ($_POST['name'] ?? ''), 120);
    $phone   = clean((string) ($_POST['phone'] ?? ''), 60);
    $comment = cleanMultiline((string) ($_POST['comment'] ?? ''), 5000);

    if ($comment === '') {
        respond(false, 'Please add a message so we know how to help.', 422);
    }

    $subject = 'Website enquiry' . ($name !== '' ? ' from ' . $name : '');
    $body    = "New enquiry from the website.\n\n"
             . 'Name    : ' . ($name  !== '' ? $name  : '(not given)') . "\n"
             . "Email   : {$email}\n"
             . 'Phone   : ' . ($phone !== '' ? $phone : '(not given)') . "\n\n"
             . "Message:\n{$comment}\n";
}

$body .= "\n----\n"
       . 'Sent: ' . gmdate('Y-m-d H:i:s') . " UTC\n"
       . 'Page: ' . clean((string) ($_SERVER['HTTP_REFERER'] ?? 'unknown'), 300) . "\n"
       . 'IP  : ' . clientIp() . "\n";

// ---------------------------------------------------------------- send

// Subject and addresses are header values, so they must stay free of line breaks.
$safeSubject = clean($subject, 180);
$headers = [
    'From'         => sprintf('%s <%s>', SITE_NAME, MAIL_FROM),
    'Reply-To'     => $email,
    'MIME-Version' => '1.0',
    'Content-Type' => 'text/plain; charset=UTF-8',
    'X-Mailer'     => 'PHP/' . PHP_VERSION,
];
$headerLines = [];
foreach ($headers as $key => $value) {
    $headerLines[] = $key . ': ' . clean((string) $value, 300);
}

$sent = @mail(
    MAIL_TO,
    '=?UTF-8?B?' . base64_encode($safeSubject) . '?=',
    $body,
    implode("\r\n", $headerLines),
    '-f' . MAIL_FROM
);

if (LOG_FILE !== '') {
    @file_put_contents(
        __DIR__ . '/' . LOG_FILE,
        '=== ' . gmdate('c') . " ({$kind}) ===\n{$body}\n",
        FILE_APPEND | LOCK_EX
    );
}

if (!$sent) {
    respond(false, 'Sorry — the message could not be sent. Please email us directly at ' . MAIL_TO . '.', 500);
}

respond(true, $kind === 'subscribe'
    ? 'Thanks — you are on the list.'
    : 'Thanks — your enquiry has been sent. We will reply shortly.');
