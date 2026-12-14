const nodemailer = require("nodemailer");

const DEFAULT_HOST = "smtp.gmail.com";
const DEFAULT_PORT = 465;
const DEFAULT_FROM_NAME = "SecureAuth";
const DEFAULT_MAX_ATTEMPTS = 2;
const DEFAULT_RETRY_DELAY_MS = 600;
const MAX_LOG_TEXT = 300;

const RETRYABLE_ERROR_CODES = new Set([
    "ECONNECTION",
    "ETIMEDOUT",
    "ESOCKET",
    "ECONNRESET",
    "EPIPE",
    "EDNS",
    "EAI_AGAIN",
    "EHOSTUNREACH",
    "ENETUNREACH"
]);

let transporter = null;
let transporterKey = "";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const maskEmail = (value) => {
    const address = String(value || "");
    const atIndex = address.lastIndexOf("@");
    if (atIndex < 1) return "***";

    const local = address.slice(0, atIndex);
    const domain = address.slice(atIndex + 1);
    const visible =
        local.length <= 2
            ? `${local.slice(0, 1)}***`
            : `${local[0]}***${local[local.length - 1]}`;

    return `${visible}@${domain}`;
};

// SMTP responses occasionally echo the recipient address. Keep logs useful
// without writing full addresses, credentials, or message contents.
const redact = (value) =>
    String(value || "")
        .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, (match) => maskEmail(match))
        .slice(0, MAX_LOG_TEXT);

const recipientDomain = (to) => {
    const first = Array.isArray(to) ? to[0] : to;
    const address = first && typeof first === "object" ? first.address : first;
    const value = String(address || "");
    const atIndex = value.lastIndexOf("@");
    return atIndex > -1 ? value.slice(atIndex + 1).toLowerCase() : "unknown";
};

const getMailConfig = () => {
    const emailUser = process.env.EMAIL_USER;
    const emailPass = process.env.EMAIL_PASS;

    if (!emailUser || !emailPass) {
        return null;
    }

    const parsedPort = Number(process.env.SMTP_PORT);
    const port = Number.isInteger(parsedPort) && parsedPort > 0 ? parsedPort : DEFAULT_PORT;
    const secure =
        process.env.SMTP_SECURE === "true" ||
        (process.env.SMTP_SECURE !== "false" && port === 465);

    return {
        host: process.env.SMTP_HOST || DEFAULT_HOST,
        port,
        secure,
        auth: {
            user: emailUser,
            pass: emailPass
        },
        // Fail fast instead of letting a serverless request hang until Vercel
        // kills the function. The bounded retry keeps a transient failure
        // inside the default function duration.
        connectionTimeout: 4000,
        greetingTimeout: 4000,
        socketTimeout: 12000
    };
};

const getTransporter = () => {
    const config = getMailConfig();

    if (!config) {
        return null;
    }

    const key = `${config.host}|${config.port}|${config.secure}|${config.auth.user}`;
    if (!transporter || transporterKey !== key) {
        transporter = nodemailer.createTransport(config);
        transporterKey = key;
    }

    return transporter;
};

const getFromAddress = () => {
    const name = String(process.env.EMAIL_FROM_NAME || DEFAULT_FROM_NAME).trim() || DEFAULT_FROM_NAME;
    const address = process.env.EMAIL_FROM || process.env.EMAIL_USER;
    return { name, address };
};

const getMaxAttempts = () => {
    const parsed = Number(process.env.EMAIL_MAX_ATTEMPTS);
    if (!Number.isInteger(parsed) || parsed < 1) return DEFAULT_MAX_ATTEMPTS;
    return Math.min(parsed, 5);
};

const getRetryDelayMs = () => {
    const parsed = Number(process.env.EMAIL_RETRY_DELAY_MS);
    if (!Number.isFinite(parsed) || parsed < 0) return DEFAULT_RETRY_DELAY_MS;
    return parsed;
};

const isRetryable = (error) => {
    if (!error) return false;
    if (RETRYABLE_ERROR_CODES.has(error.code)) return true;

    const responseCode = Number(error.responseCode);
    // SMTP 4xx replies are transient by definition (greylisting, throttling,
    // temporary mailbox issues). 5xx replies are permanent and must not retry.
    return Number.isFinite(responseCode) && responseCode >= 400 && responseCode < 500;
};

const responseCodeFrom = (response) => {
    const match = String(response || "").match(/^(\d{3})/);
    return match ? Number(match[1]) : null;
};

const logDelivery = (details) => {
    console.log(`[email] delivered ${JSON.stringify(details)}`);
};

const logFailure = (details) => {
    console.error(`[email] delivery failed ${JSON.stringify(details)}`);
};

const sendEmail = async ({ to, subject, html, text }) => {
    if (!to || !subject) {
        throw new Error("sendEmail requires both a recipient and a subject");
    }

    const activeTransporter = getTransporter();
    const domain = recipientDomain(to);

    if (!activeTransporter) {
        // Development fallback: the API surfaces the OTP to the local UI when
        // SMTP is absent. Never print message bodies or codes to the console.
        console.log(
            `[email] SMTP not configured; delivery skipped ${JSON.stringify({
                recipientDomain: domain,
                subject
            })}`
        );
        return { success: true, mode: "development" };
    }

    const from = getFromAddress();
    const replyTo = process.env.EMAIL_REPLY_TO || from.address;
    const maxAttempts = getMaxAttempts();
    const retryDelayMs = getRetryDelayMs();
    const transportHost = process.env.SMTP_HOST || DEFAULT_HOST;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        try {
            const info = await activeTransporter.sendMail({
                from,
                to,
                replyTo,
                subject,
                text,
                html,
                headers: {
                    // RFC 3834: identifies automated transactional mail and
                    // prevents vacation responders from replying to it.
                    "Auto-Submitted": "auto-generated",
                    "X-Auto-Response-Suppress": "All"
                }
            });

            const accepted = Array.isArray(info.accepted) ? info.accepted.length : 0;
            const rejected = Array.isArray(info.rejected) ? info.rejected.length : 0;

            if (accepted === 0 && rejected > 0) {
                const rejection = new Error("SMTP rejected the recipient");
                rejection.code = "EENVELOPE";
                rejection.responseCode = responseCodeFrom(info.response);
                throw rejection;
            }

            logDelivery({
                messageId: info.messageId || null,
                recipientDomain: domain,
                transportHost,
                accepted,
                rejected,
                responseCode: responseCodeFrom(info.response),
                attempts: attempt
            });

            return {
                success: true,
                mode: "smtp",
                messageId: info.messageId || null,
                accepted,
                rejected,
                responseCode: responseCodeFrom(info.response),
                attempts: attempt
            };
        } catch (error) {
            const attemptsLeft = maxAttempts - attempt;
            const retryable = isRetryable(error);

            if (retryable && attemptsLeft > 0) {
                console.warn(
                    `[email] transient failure; retrying ${JSON.stringify({
                        recipientDomain: domain,
                        transportHost,
                        attempt,
                        attemptsLeft,
                        responseCode: error.responseCode || null,
                        code: error.code || null
                    })}`
                );
                await sleep(retryDelayMs * attempt);
                continue;
            }

            error.attempts = attempt;
            logFailure({
                recipientDomain: domain,
                transportHost,
                attempts: attempt,
                retryable,
                code: error.code || null,
                responseCode: error.responseCode || null,
                command: error.command || null,
                response: redact(error.response || error.message)
            });

            throw error;
        }
    }

    // The loop either returns or throws; this satisfies static analysis.
    throw new Error("Email delivery failed");
};

module.exports = sendEmail;
