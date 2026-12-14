jest.mock("nodemailer", () => ({ createTransport: jest.fn() }));

const originalEnv = { ...process.env };

const loadMailer = () => {
    jest.resetModules();
    const nodemailer = require("nodemailer");
    const sendEmail = require("../../utils/sendEmail");
    return { nodemailer, sendEmail };
};

const smtpInfo = (overrides = {}) => ({
    messageId: "<test-message@example.com>",
    accepted: ["recipient@example.com"],
    rejected: [],
    response: "250 2.0.0 OK",
    ...overrides
});

describe("Unit Test: sendEmail Utility", () => {
    let consoleLog;
    let consoleWarn;
    let consoleError;

    beforeEach(() => {
        jest.clearAllMocks();
        process.env = { ...originalEnv };

        delete process.env.EMAIL_USER;
        delete process.env.EMAIL_PASS;
        delete process.env.EMAIL_FROM;
        delete process.env.EMAIL_FROM_NAME;
        delete process.env.EMAIL_REPLY_TO;
        delete process.env.SMTP_HOST;
        delete process.env.SMTP_PORT;
        delete process.env.SMTP_SECURE;
        delete process.env.EMAIL_MAX_ATTEMPTS;
        delete process.env.EMAIL_RETRY_DELAY_MS;

        consoleLog = jest.spyOn(console, "log").mockImplementation(() => {});
        consoleWarn = jest.spyOn(console, "warn").mockImplementation(() => {});
        consoleError = jest.spyOn(console, "error").mockImplementation(() => {});
    });

    afterEach(() => {
        consoleLog.mockRestore();
        consoleWarn.mockRestore();
        consoleError.mockRestore();
        process.env = { ...originalEnv };
    });

    it("returns development mode without logging the message contents when SMTP is missing", async () => {
        const { sendEmail } = loadMailer();

        const result = await sendEmail({
            to: "someone@test.com",
            subject: "Test Subject",
            text: "Your code is 123456"
        });

        expect(result).toEqual({ success: true, mode: "development" });

        const logged = consoleLog.mock.calls.flat().join(" ");
        expect(logged).toContain("recipientDomain");
        expect(logged).not.toContain("123456");
        expect(logged).not.toContain("someone@test.com");
    });

    it("uses SecureAuth branding and returns delivery diagnostics", async () => {
        process.env.EMAIL_USER = "mailer@example.com";
        process.env.EMAIL_PASS = "app-password";

        const { nodemailer, sendEmail } = loadMailer();
        const sendMail = jest.fn().mockResolvedValue(smtpInfo());
        nodemailer.createTransport.mockReturnValue({ sendMail });

        const result = await sendEmail({
            to: "recipient@example.com",
            subject: "SecureAuth Password Reset Code",
            text: "Your code is 123456"
        });

        expect(nodemailer.createTransport).toHaveBeenCalledWith(
            expect.objectContaining({
                host: "smtp.gmail.com",
                port: 465,
                secure: true,
                auth: { user: "mailer@example.com", pass: "app-password" }
            })
        );

        const message = sendMail.mock.calls[0][0];
        expect(message.from).toEqual({ name: "SecureAuth", address: "mailer@example.com" });
        expect(message.replyTo).toBe("mailer@example.com");
        expect(message.headers).toEqual(
            expect.objectContaining({
                "Auto-Submitted": "auto-generated",
                "X-Auto-Response-Suppress": "All"
            })
        );
        expect(result).toEqual(
            expect.objectContaining({
                success: true,
                mode: "smtp",
                accepted: 1,
                rejected: 0,
                responseCode: 250,
                attempts: 1
            })
        );
    });

    it("supports a transactional provider through SMTP and sender overrides", async () => {
        process.env.EMAIL_USER = "smtp-login@example.com";
        process.env.EMAIL_PASS = "app-password";
        process.env.SMTP_HOST = "smtp.brevo.com";
        process.env.SMTP_PORT = "587";
        process.env.SMTP_SECURE = "false";
        process.env.EMAIL_FROM = "no-reply@secureauth.example";
        process.env.EMAIL_REPLY_TO = "support@secureauth.example";

        const { nodemailer, sendEmail } = loadMailer();
        const sendMail = jest.fn().mockResolvedValue(smtpInfo());
        nodemailer.createTransport.mockReturnValue({ sendMail });

        await sendEmail({
            to: "recipient@example.com",
            subject: "SecureAuth Password Reset Code",
            text: "Your code is 123456"
        });

        expect(nodemailer.createTransport).toHaveBeenCalledWith(
            expect.objectContaining({
                host: "smtp.brevo.com",
                port: 587,
                secure: false
            })
        );

        const message = sendMail.mock.calls[0][0];
        expect(message.from).toEqual({
            name: "SecureAuth",
            address: "no-reply@secureauth.example"
        });
        expect(message.replyTo).toBe("support@secureauth.example");
    });

    it("retries transient SMTP 4xx failures", async () => {
        process.env.EMAIL_USER = "mailer@example.com";
        process.env.EMAIL_PASS = "app-password";
        process.env.EMAIL_RETRY_DELAY_MS = "0";

        const { nodemailer, sendEmail } = loadMailer();
        const transient = Object.assign(new Error("Try again later"), {
            code: "EENVELOPE",
            responseCode: 451
        });
        const sendMail = jest
            .fn()
            .mockRejectedValueOnce(transient)
            .mockResolvedValueOnce(smtpInfo());
        nodemailer.createTransport.mockReturnValue({ sendMail });

        const result = await sendEmail({
            to: "recipient@example.com",
            subject: "SecureAuth Password Reset Code",
            text: "Your code is 123456"
        });

        expect(sendMail).toHaveBeenCalledTimes(2);
        expect(result.attempts).toBe(2);
        expect(consoleWarn.mock.calls.flat().join(" ")).toContain("retrying");
    });

    it("does not retry permanent SMTP 5xx failures and redacts the recipient", async () => {
        process.env.EMAIL_USER = "mailer@example.com";
        process.env.EMAIL_PASS = "app-password";

        const { nodemailer, sendEmail } = loadMailer();
        const permanent = Object.assign(new Error("Invalid recipient a@example.com"), {
            code: "EENVELOPE",
            responseCode: 550,
            response: "550 5.1.1 a@example.com user unknown"
        });
        const sendMail = jest.fn().mockRejectedValue(permanent);
        nodemailer.createTransport.mockReturnValue({ sendMail });

        await expect(
            sendEmail({
                to: "a@example.com",
                subject: "SecureAuth Password Reset Code",
                text: "Your code is 123456"
            })
        ).rejects.toMatchObject({ responseCode: 550, attempts: 1 });

        expect(sendMail).toHaveBeenCalledTimes(1);

        const failureLog = consoleError.mock.calls.flat().join(" ");
        expect(failureLog).toContain("delivery failed");
        expect(failureLog).not.toContain("a@example.com");
        expect(failureLog).toContain("a***@example.com");
    });

    it("treats a fully rejected envelope as a delivery failure", async () => {
        process.env.EMAIL_USER = "mailer@example.com";
        process.env.EMAIL_PASS = "app-password";

        const { nodemailer, sendEmail } = loadMailer();
        const sendMail = jest.fn().mockResolvedValue(
            smtpInfo({
                accepted: [],
                rejected: ["recipient@example.com"],
                response: "550 5.1.1 User unknown"
            })
        );
        nodemailer.createTransport.mockReturnValue({ sendMail });

        await expect(
            sendEmail({
                to: "recipient@example.com",
                subject: "SecureAuth Password Reset Code",
                text: "Your code is 123456"
            })
        ).rejects.toMatchObject({ code: "EENVELOPE", responseCode: 550, attempts: 1 });
    });
});
