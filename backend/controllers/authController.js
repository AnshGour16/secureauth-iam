const mongoose = require("mongoose");
const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");
const Invitation = require("../models/Invitation");
const bcrypt = require("bcrypt");
const sendEmail = require("../utils/sendEmail");
const { signToken } = require("../utils/token");
const { validatePassword } = require("../utils/passwordPolicy");
const escapeHtml = require("../utils/escapeHtml");
const { issueOtp, verifyOtpCode } = require("../utils/otp");
const {
    isEmailVerificationRequired,
    issueEmailVerificationToken,
    consumeEmailVerificationToken,
    buildEmailVerificationUrl,
    getAppUrl
} = require("../utils/emailVerification");
const { hashInvitationToken } = require("../utils/invitation");
const { recordAuditEvent } = require("../utils/auditLog");
const {
    COOKIE_NAME,
    generateRefreshToken,
    hashRefreshToken,
    getRefreshTokenTtlMs,
    getRefreshCookieOptions,
    getClearRefreshCookieOptions,
    issueRefreshToken,
    revokeRefreshToken,
    revokeAllRefreshTokensForUser,
    revokeOtherRefreshTokensForUser,
    revokeRefreshTokenById,
    listActiveRefreshTokensForUser
} = require("../utils/refreshToken");

const BCRYPT_ROUNDS = 12;
const ROTATION_GRACE_MS = 10 * 1000;

const serializeUser = (user) => ({
    id: user._id,
    name: user.name,
    email: user.email,
    role: user.role || "user",
    isActive: user.isActive !== false,
    isDemo: Boolean(user.isDemo),
    emailVerified: user.emailVerified !== false,
    lastLogin: user.lastLogin
});

const emailShell = (title, bodyHtml, { appUrl = "" } = {}) => {
    const footerLink = appUrl
        ? `<p style="text-align: center; font-size: 12px; color: #94a3b8; margin: 8px 0 0;">
               <a href="${escapeHtml(appUrl)}" style="color: #4f46e5; text-decoration: none;">Open SecureAuth</a>
           </p>`
        : "";

    return `
    <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;">
        <p style="text-align: center; margin: 0 0 18px; color: #4f46e5; font-size: 12px; font-weight: bold; letter-spacing: 2px; text-transform: uppercase;">SecureAuth</p>
        <h2 style="color: #1e1b4b; text-align: center; margin: 0 0 20px;">${title}</h2>
        ${bodyHtml}
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 24px 0;" />
        <p style="text-align: center; font-size: 12px; color: #94a3b8; margin: 0;">SecureAuth &middot; Automated account security message</p>
        ${footerLink}
    </div>
`;
};

/**
 * Sends a verification link and returns the raw token so development
 * environments without SMTP can surface it. The token is only ever persisted
 * as a SHA-256 hash.
 */
const sendVerificationEmail = async (req, user) => {
    const rawToken = await issueEmailVerificationToken(user);
    const verificationUrl = buildEmailVerificationUrl(req, rawToken);

    const html = emailShell(
        "Verify Your Email Address",
        `<p>Hello <strong>${escapeHtml(user.name)}</strong>,</p>
         <p>Confirm this address to finish setting up your account. The link is valid for <strong>24 hours</strong>.</p>
         <p style="text-align: center; margin: 28px 0;">
             <a href="${escapeHtml(verificationUrl)}" style="display: inline-block; background: #4f46e5; color: #ffffff; text-decoration: none; padding: 12px 24px; border-radius: 8px; font-weight: bold;">Verify Email Address</a>
         </p>
         <p style="color: #64748b; font-size: 14px;">If the button does not work, copy this link into your browser:</p>
         <p style="word-break: break-all; font-size: 13px; color: #4f46e5;">${escapeHtml(verificationUrl)}</p>
         <p style="color: #64748b; font-size: 14px;">If you did not create this account, you can ignore this email.</p>`,
        { appUrl: getAppUrl(req) }
    );

    await sendEmail({
        to: user.email,
        subject: "Verify your SecureAuth email address",
        text: `Verify your SecureAuth email address: ${verificationUrl}`,
        html
    });

    return verificationUrl;
};

const isDevelopmentWithoutSmtp = () =>
    process.env.NODE_ENV !== "production" &&
    (!process.env.EMAIL_USER || !process.env.EMAIL_PASS);

// 1. REGISTER USER
const register = async (req, res) => {
    try {
        const { name, email, password } = req.body;

        // Check required fields
        if (!name || !email || !password) {
            return res.status(400).json({
                success: false,
                message: "All fields are required"
            });
        }

        // Type checking to prevent NoSQL operator injection
        if (typeof name !== "string" || typeof email !== "string" || typeof password !== "string") {
            return res.status(400).json({
                success: false,
                message: "Invalid input types"
            });
        }

        const trimmedName = name.trim();
        if (trimmedName.length === 0) {
            return res.status(400).json({
                success: false,
                message: "Name cannot be empty"
            });
        }

        if (trimmedName.length > 100) {
            return res.status(400).json({
                success: false,
                message: "Name cannot exceed 100 characters"
            });
        }

        // Names are rendered in admin tables and emails. Reject HTML delimiters
        // at the boundary; output escaping is still applied as defence in depth.
        if (/[<>]/.test(trimmedName)) {
            return res.status(400).json({
                success: false,
                message: "Name contains invalid characters"
            });
        }

        if (email.length > 255) {
            return res.status(400).json({
                success: false,
                message: "Email cannot exceed 255 characters"
            });
        }

        // Email regex validation
        const emailRegex = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({
                success: false,
                message: "Please provide a valid email address"
            });
        }

        const passwordError = validatePassword(password);
        if (passwordError) {
            return res.status(400).json({
                success: false,
                message: passwordError
            });
        }

        // Check if email already exists
        const normalizedEmail = email.toLowerCase().trim();
        const existingUser = await User.findOne({ email: normalizedEmail });

        if (existingUser) {
            return res.status(409).json({
                success: false,
                message: "Email already registered"
            });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, BCRYPT_ROUNDS);

        // Public registration can NEVER choose a role. Admins are provisioned
        // separately (seed script / invite flow / trusted back office).
        const role = "user";
        const verificationRequired = isEmailVerificationRequired();

        // Save new user in MongoDB. When verification is enabled, the account
        // starts unverified and login is refused until the link is used.
        const newUser = await User.create({
            name: trimmedName,
            email: normalizedEmail,
            password: hashedPassword,
            role,
            emailVerified: !verificationRequired
        });

        let devVerificationUrl;
        if (verificationRequired) {
            try {
                const verificationUrl = await sendVerificationEmail(req, newUser);
                if (isDevelopmentWithoutSmtp()) {
                    devVerificationUrl = verificationUrl;
                }
            } catch (emailError) {
                // The account exists and the user can request another link, so
                // do not fail registration because SMTP is temporarily down.
                console.error("Verification Email Delivery Error:", emailError.code || "unknown");
            }
        }

        await recordAuditEvent({
            req,
            event: "auth.registered",
            actor: newUser,
            metadata: { verificationRequired }
        });

        const response = {
            success: true,
            message: verificationRequired
                ? "Account created. Check your email to verify your address before signing in."
                : "User registered successfully",
            userId: newUser._id,
            role: newUser.role,
            emailVerified: newUser.emailVerified !== false,
            verificationRequired
        };

        if (devVerificationUrl) {
            response.devVerificationUrl = devVerificationUrl;
        }

        res.status(201).json(response);

    } catch (error) {
        console.error("Register Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 2. LOGIN USER
const login = async (req, res) => {
    try {
        const { email, password } = req.body;

        // Check fields
        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: "Email and password are required"
            });
        }

        // Type checking to prevent NoSQL operator injection
        if (typeof email !== "string" || typeof password !== "string") {
            return res.status(400).json({
                success: false,
                message: "Invalid input types"
            });
        }

        if (password.length > 128) {
            return res.status(401).json({
                success: false,
                message: "Invalid email or password"
            });
        }

        const normalizedEmail = email.toLowerCase().trim();

        // Find user in MongoDB. password is select:false by default, so opt in
        // explicitly for this comparison only.
        const user = await User.findOne({ email: normalizedEmail }).select("+password");

        if (!user) {
            return res.status(401).json({
                success: false,
                message: "Invalid email or password"
            });
        }

        // Defence in depth: a user without a stored hash can never authenticate.
        if (!user.password) {
            return res.status(401).json({
                success: false,
                message: "Invalid email or password"
            });
        }

        // Account Lockout Defense: Check if account is temporarily locked
        if (user.lockUntil && user.lockUntil > new Date()) {
            const remainingMinutes = Math.ceil((user.lockUntil.getTime() - Date.now()) / (60 * 1000));
            return res.status(423).json({
                success: false,
                message: `Account is temporarily locked due to multiple failed login attempts. Try again in ${remainingMinutes} minute(s).`,
                isLocked: true,
                remainingMinutes
            });
        }

        // Account Status Check: Ensure account is active
        if (user.isActive === false) {
            return res.status(403).json({
                success: false,
                message: "This account has been deactivated by an administrator. Please contact support."
            });
        }

        // Compare password
        const isPasswordCorrect = await bcrypt.compare(
            password,
            user.password
        );

        // trust proxy is configured in server.js, so req.ip is the client IP
        // (not a spoofable raw X-Forwarded-For header).
        const clientIp = req.ip || "unknown";
        const clientDevice = req.headers["user-agent"] ? req.headers["user-agent"].substring(0, 80) : "Browser";

        if (!isPasswordCorrect) {
            user.loginAttempts = (user.loginAttempts || 0) + 1;
            let message = "Invalid email or password";

            if (user.loginAttempts >= 5) {
                user.lockUntil = new Date(Date.now() + 15 * 60 * 1000); // 15-minute lock
                user.loginAttempts = 0;
                message = "Account locked for 15 minutes due to 5 consecutive failed login attempts.";
            }

            if (!user.loginHistory) user.loginHistory = [];
            user.loginHistory.unshift({
                timestamp: new Date(),
                ip: clientIp,
                device: clientDevice,
                status: "failed"
            });
            if (user.loginHistory.length > 10) user.loginHistory = user.loginHistory.slice(0, 10);

            await user.save();

            await recordAuditEvent({
                req,
                event: "auth.login_failed",
                status: "failure",
                target: user,
                metadata: { reason: user.lockUntil ? "locked" : "bad_password" }
            });

            return res.status(401).json({
                success: false,
                message,
                attemptsRemaining: user.lockUntil ? 0 : Math.max(0, 5 - user.loginAttempts)
            });
        }

        // Verification is checked only after the password matches so an
        // attacker cannot probe which addresses exist or are unverified.
        if (isEmailVerificationRequired() && user.emailVerified === false) {
            await recordAuditEvent({
                req,
                event: "auth.login_blocked_unverified",
                status: "denied",
                target: user
            });

            return res.status(403).json({
                success: false,
                code: "EMAIL_NOT_VERIFIED",
                email: user.email,
                message: "Please verify your email address before signing in."
            });
        }

        // Successful Login: Reset lockout counters & log activity
        user.loginAttempts = 0;
        user.lockUntil = null;
        user.lastLogin = new Date();
        user.lastLoginIp = clientIp;
        user.lastLoginDevice = clientDevice;

        if (!user.loginHistory) user.loginHistory = [];
        user.loginHistory.unshift({
            timestamp: new Date(),
            ip: clientIp,
            device: clientDevice,
            status: "success"
        });
        if (user.loginHistory.length > 10) user.loginHistory = user.loginHistory.slice(0, 10);

        await user.save();

        // Generate a short-lived access token plus a rotating refresh session.
        const token = signToken(user);
        const refreshToken = await issueRefreshToken(user, req);

        res.cookie(COOKIE_NAME, refreshToken, getRefreshCookieOptions());

        await recordAuditEvent({
            req,
            event: "auth.login",
            actor: user
        });

        res.status(200).json({
            success: true,
            message: "Login successful",
            token,
            user: serializeUser(user)
        });

    } catch (error) {
        console.error("Login Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 3. ROTATE THE REFRESH SESSION
const refreshSession = async (req, res) => {
    const presentedToken = req.cookies ? req.cookies[COOKIE_NAME] : null;
    const clearCookie = () => res.clearCookie(COOKIE_NAME, getClearRefreshCookieOptions());

    if (!presentedToken) {
        return res.status(401).json({
            success: false,
            message: "Refresh session missing. Please sign in again."
        });
    }

    try {
        const record = await RefreshToken.findOne({
            tokenHash: hashRefreshToken(presentedToken)
        });

        if (!record) {
            clearCookie();
            return res.status(401).json({
                success: false,
                message: "Refresh session is invalid. Please sign in again."
            });
        }

        // Replaying an already-rotated token is a theft signal. Allow a short
        // grace window so two tabs refreshing at once do not nuke the session,
        // then revoke every token for that user. During the grace window the
        // winning request's Set-Cookie is authoritative for the shared jar, so
        // this response must not clear it.
        //
        // A token that was revoked explicitly (logout, device management,
        // password change, suspension) has no replacedByTokenHash. Presenting
        // it is expected noise, not theft, so reject it without touching the
        // user's other healthy sessions.
        if (record.revokedAt) {
            if (record.replacedByTokenHash) {
                const age = Date.now() - new Date(record.revokedAt).getTime();
                if (age > ROTATION_GRACE_MS) {
                    await revokeAllRefreshTokensForUser(record.user);
                    clearCookie();
                    await recordAuditEvent({
                        req,
                        event: "auth.refresh_reuse_detected",
                        status: "denied",
                        target: record.user,
                        isDemo: false
                    });
                }
            } else {
                clearCookie();
            }

            return res.status(401).json({
                success: false,
                message: record.replacedByTokenHash
                    ? "Refresh session has already been used. Please sign in again."
                    : "Refresh session has been revoked. Please sign in again."
            });
        }

        if (new Date(record.expiresAt) <= new Date()) {
            record.revokedAt = new Date();
            await record.save();
            clearCookie();
            return res.status(401).json({
                success: false,
                message: "Refresh session expired. Please sign in again."
            });
        }

        const user = await User.findById(record.user);
        if (!user || user.isActive === false) {
            await revokeAllRefreshTokensForUser(record.user);
            clearCookie();
            return res.status(401).json({
                success: false,
                message: "Session is no longer valid. Please sign in again."
            });
        }

        if ((record.tokenVersion || 0) !== (user.tokenVersion || 0)) {
            record.revokedAt = new Date();
            await record.save();
            clearCookie();
            return res.status(401).json({
                success: false,
                message: "Session has been revoked. Please sign in again."
            });
        }

        const newToken = generateRefreshToken();
        const newTokenHash = hashRefreshToken(newToken);

        // Atomically claim the old record. If another request won the race,
        // this one must not mint a second valid session.
        const claimed = await RefreshToken.findOneAndUpdate(
            { _id: record._id, revokedAt: null },
            { $set: { revokedAt: new Date(), replacedByTokenHash: newTokenHash } },
            { returnDocument: "after" }
        );

        if (!claimed) {
            // Another request rotated this token between our read and write.
            // Its response sets the new cookie in the shared browser jar; do
            // not clear it here or the winning session is lost.
            return res.status(401).json({
                success: false,
                message: "Refresh session has already been used. Please sign in again."
            });
        }

        const now = new Date();
        await RefreshToken.create({
            user: user._id,
            tokenHash: newTokenHash,
            tokenVersion: user.tokenVersion || 0,
            // Keep the device-list identity stable across rotations.
            sessionId: record.sessionId || `legacy-${record._id}`,
            sessionStartedAt: record.sessionStartedAt || record.createdAt || now,
            lastUsedAt: now,
            expiresAt: new Date(now.getTime() + getRefreshTokenTtlMs()),
            createdByIp: req.ip || null,
            userAgent: req.headers["user-agent"]
                ? String(req.headers["user-agent"]).substring(0, 80)
                : null
        });

        res.cookie(COOKIE_NAME, newToken, getRefreshCookieOptions());
        res.status(200).json({
            success: true,
            token: signToken(user),
            user: serializeUser(user)
        });
    } catch (error) {
        console.error("Refresh Session Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 4. LOGOUT - REVOKE THE REFRESH SESSION
const logout = async (req, res) => {
    try {
        const presentedToken = req.cookies ? req.cookies[COOKIE_NAME] : null;
        await revokeRefreshToken(presentedToken);
        res.clearCookie(COOKIE_NAME, getClearRefreshCookieOptions());
        res.status(200).json({
            success: true,
            message: "Signed out successfully"
        });
    } catch (error) {
        console.error("Logout Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 5. FORGOT PASSWORD - GENERATE & SEND OTP
const forgotPassword = async (req, res) => {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({
                success: false,
                message: "Email is required"
            });
        }

        if (typeof email !== "string") {
            return res.status(400).json({
                success: false,
                message: "Valid email is required"
            });
        }

        const normalizedEmail = email.toLowerCase().trim();
        const emailRegex = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
        if (!emailRegex.test(normalizedEmail)) {
            return res.status(400).json({
                success: false,
                message: "Please provide a valid email address"
            });
        }

        const user = await User.findOne({ email: normalizedEmail });

        // Always return the same response whether or not the account exists.
        // This prevents account enumeration. In development, the OTP is echoed
        // back so the flow can be tested without SMTP. In production it never is.
        const genericResponse = {
            success: true,
            message: "If an account exists for that email, a verification code has been sent."
        };

        if (!user) {
            return res.status(200).json(genericResponse);
        }

        // Demo accounts are read-only. Do not let a visitor reset their
        // password and break the shared demo for everyone else.
        const demoReadOnly = process.env.DEMO_READ_ONLY !== "false";
        if (user.isDemo && demoReadOnly) {
            return res.status(200).json(genericResponse);
        }

        // Six-digit CSPRNG code. Only an HMAC digest is stored, in a dedicated
        // collection with a TTL index; the user document never holds a code.
        const otp = await issueOtp(user, req);
        const appUrl = getAppUrl(req);

        const emailHtml = emailShell(
            "Reset your SecureAuth password",
            `<p>Hello <strong>${escapeHtml(user.name)}</strong>,</p>
             <p>We received a request to reset the password for your SecureAuth account. Enter this one-time code to continue:</p>
             <div style="text-align: center; margin: 30px 0;">
                 <span style="display: inline-block; font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #1e1b4b; background: #e0e7ff; padding: 12px 24px; border-radius: 8px;">${otp}</span>
             </div>
             <p style="color: #64748b; font-size: 14px;">This code expires in <strong>10 minutes</strong> and can be used once.</p>
             <p style="color: #64748b; font-size: 14px;">If you requested more than one code, use only the newest email. Older codes are invalid.</p>
             <p style="color: #64748b; font-size: 14px;">If you did not request a password reset, you can safely ignore this email. Your password will not change.</p>
             <p style="color: #64748b; font-size: 14px;">SecureAuth will never ask you to share this code.</p>`,
            { appUrl }
        );

        const emailTextLines = [
            `Your SecureAuth password reset code is: ${otp}`,
            "",
            "Enter this code within 10 minutes to reset your password. The code can be used once.",
            "If you requested more than one code, use only the newest email. Older codes are invalid.",
            "If you did not request a password reset, ignore this email; your password will not change."
        ];
        if (appUrl) {
            emailTextLines.push(`Open SecureAuth: ${appUrl}`);
        }
        const emailText = emailTextLines.join("\n");

        // Await email delivery so serverless lambda (Vercel) does not terminate prematurely
        let delivery;
        try {
            delivery = await sendEmail({
                to: user.email,
                subject: "SecureAuth Password Reset Code",
                text: emailText,
                html: emailHtml
            });
        } catch (emailErr) {
            console.error("OTP Email Delivery Error:", emailErr.code || "unknown");
            // Record delivery failures so a silent SMTP problem shows up in the
            // admin audit trail instead of only in transient runtime logs.
            await recordAuditEvent({
                req,
                event: "auth.password_reset_email_failed",
                status: "failure",
                actor: user,
                metadata: {
                    channel: "email",
                    failureCode: emailErr.code || "unknown",
                    responseCode: emailErr.responseCode || null,
                    attempts: emailErr.attempts || null
                }
            });

            // Production stays generic to avoid account enumeration. Other
            // environments return a clear error so a broken SMTP setup is
            // noticed immediately during development.
            if (process.env.NODE_ENV === "production") {
                return res.status(200).json(genericResponse);
            }

            return res.status(502).json({
                success: false,
                message: "Email delivery failed. Please try again in a moment."
            });
        }

        await recordAuditEvent({
            req,
            event: "auth.password_reset_requested",
            actor: user,
            metadata: {
                channel: "email",
                delivery: (delivery && delivery.mode) || "smtp",
                attempts: (delivery && delivery.attempts) || 1
            }
        });

        const response = {
            success: genericResponse.success,
            message: genericResponse.message
        };

        // Convenience only for local development with no SMTP configured.
        if (isDevelopmentWithoutSmtp()) {
            response.devOtp = otp;
        }

        res.status(200).json(response);

    } catch (error) {
        console.error("Forgot Password Error:", error);
        res.status(500).json({
            success: false,
            message: "Error sending OTP. Please try again."
        });
    }
};

const otpFailureResponse = (res, result) => {
    if (result.reason === "expired") {
        return res.status(400).json({
            success: false,
            message: "OTP has expired. Please request a new one."
        });
    }

    if (result.reason === "too_many") {
        return res.status(400).json({
            success: false,
            message: "Too many failed attempts. This OTP has been invalidated. Please request a new one."
        });
    }

    return res.status(400).json({
        success: false,
        message: "Invalid OTP code",
        attemptsRemaining: result.attemptsRemaining
    });
};

// 6. VERIFY OTP
const verifyOtp = async (req, res) => {
    try {
        const { email, otp } = req.body;

        if (!email || !otp) {
            return res.status(400).json({
                success: false,
                message: "Email and OTP are required"
            });
        }

        if (typeof email !== "string") {
            return res.status(400).json({
                success: false,
                message: "Invalid email format"
            });
        }

        const cleanOtp = String(otp).trim();
        if (!/^\d{6}$/.test(cleanOtp)) {
            return res.status(400).json({
                success: false,
                message: "Invalid OTP code"
            });
        }

        const normalizedEmail = email.toLowerCase().trim();
        const user = await User.findOne({ email: normalizedEmail });

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const result = await verifyOtpCode(user, cleanOtp, { consume: false });
        if (!result.ok) {
            return otpFailureResponse(res, result);
        }

        res.status(200).json({
            success: true,
            message: "OTP verified successfully"
        });

    } catch (error) {
        console.error("Verify OTP Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 7. RESET PASSWORD
const resetPassword = async (req, res) => {
    try {
        const { email, otp, newPassword } = req.body;

        if (!email || !otp || !newPassword) {
            return res.status(400).json({
                success: false,
                message: "Email, OTP, and new password are required"
            });
        }

        if (typeof email !== "string" || typeof newPassword !== "string") {
            return res.status(400).json({
                success: false,
                message: "Invalid input types"
            });
        }

        const passwordError = validatePassword(newPassword);
        if (passwordError) {
            return res.status(400).json({
                success: false,
                message: passwordError
            });
        }

        const cleanOtp = String(otp).trim();
        if (!/^\d{6}$/.test(cleanOtp)) {
            return res.status(400).json({
                success: false,
                message: "Invalid OTP code"
            });
        }

        const normalizedEmail = email.toLowerCase().trim();
        const user = await User.findOne({ email: normalizedEmail });

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        // Demo accounts are read-only. forgotPassword never issues them an
        // OTP, but refuse outright in case one is live from a previous flow.
        if (user.isDemo && process.env.DEMO_READ_ONLY !== "false") {
            return res.status(403).json({
                success: false,
                message: "Demo accounts cannot be modified."
            });
        }

        const result = await verifyOtpCode(user, cleanOtp, { consume: true });
        if (!result.ok) {
            return otpFailureResponse(res, result);
        }

        // Hash new password. Increment tokenVersion so every existing session
        // for this user is invalidated immediately after a reset.
        const hashedPassword = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);

        user.password = hashedPassword;
        user.tokenVersion = (user.tokenVersion || 0) + 1;
        await user.save();

        // A reset signs out every device, including any stolen refresh token.
        await revokeAllRefreshTokensForUser(user._id);
        res.clearCookie(COOKIE_NAME, getClearRefreshCookieOptions());

        await recordAuditEvent({
            req,
            event: "auth.password_reset_completed",
            actor: user
        });

        res.status(200).json({
            success: true,
            message: "Password reset successfully! You can now log in with your new password."
        });

    } catch (error) {
        console.error("Reset Password Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 8. EMAIL VERIFICATION - CONSUME LINK
const verifyEmail = async (req, res) => {
    try {
        const { token } = req.body;

        if (!token || typeof token !== "string" || token.length > 512) {
            return res.status(400).json({
                success: false,
                message: "A valid verification token is required."
            });
        }

        const userId = await consumeEmailVerificationToken(token);
        if (!userId) {
            return res.status(400).json({
                success: false,
                message: "This verification link is invalid or has expired. Request a new one."
            });
        }

        const user = await User.findById(userId);
        if (!user) {
            return res.status(400).json({
                success: false,
                message: "This verification link is no longer valid."
            });
        }

        if (user.emailVerified !== true) {
            user.emailVerified = true;
            await user.save();
        }

        await recordAuditEvent({
            req,
            event: "auth.email_verified",
            actor: user
        });

        res.status(200).json({
            success: true,
            message: "Email verified successfully. You can now sign in."
        });

    } catch (error) {
        console.error("Verify Email Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 9. EMAIL VERIFICATION - RESEND LINK
const resendVerification = async (req, res) => {
    try {
        const { email } = req.body;
        const genericResponse = {
            success: true,
            message: "If an unverified account exists for that email, a new verification link has been sent."
        };

        if (!email || typeof email !== "string" || email.length > 255) {
            return res.status(400).json({
                success: false,
                message: "A valid email address is required."
            });
        }

        const normalizedEmail = email.toLowerCase().trim();
        const user = await User.findOne({ email: normalizedEmail });

        if (!user || user.emailVerified === true) {
            return res.status(200).json(genericResponse);
        }

        let devVerificationUrl;
        try {
            const verificationUrl = await sendVerificationEmail(req, user);
            if (isDevelopmentWithoutSmtp()) {
                devVerificationUrl = verificationUrl;
            }
        } catch (emailError) {
            console.error("Verification Email Delivery Error:", emailError.code || "unknown");
            if (process.env.NODE_ENV === "production") {
                return res.status(200).json(genericResponse);
            }
        }

        await recordAuditEvent({
            req,
            event: "auth.verification_resent",
            target: user
        });

        const response = { ...genericResponse };
        if (devVerificationUrl) {
            response.devVerificationUrl = devVerificationUrl;
        }

        return res.status(200).json(response);

    } catch (error) {
        console.error("Resend Verification Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 10. INVITATION - INSPECT TOKEN
const getInvitation = async (req, res) => {
    try {
        const { token } = req.query;

        if (!token || typeof token !== "string" || token.length > 512) {
            return res.status(400).json({
                success: false,
                message: "A valid invitation token is required."
            });
        }

        const invitation = await Invitation.findOne({
            tokenHash: hashInvitationToken(token),
            status: "pending"
        }).lean();

        if (!invitation) {
            return res.status(404).json({
                success: false,
                message: "This invitation is invalid, already used, or revoked."
            });
        }

        if (new Date(invitation.expiresAt) <= new Date()) {
            await Invitation.updateOne(
                { _id: invitation._id, status: "pending" },
                { $set: { status: "expired" } }
            );
            return res.status(410).json({
                success: false,
                message: "This invitation has expired. Ask an administrator for a new one."
            });
        }

        res.status(200).json({
            success: true,
            invitation: {
                email: invitation.email,
                role: invitation.role,
                invitedByEmail: invitation.invitedByEmail,
                expiresAt: invitation.expiresAt
            }
        });

    } catch (error) {
        console.error("Get Invitation Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 11. INVITATION - ACCEPT AND CREATE ADMIN ACCOUNT
const acceptInvitation = async (req, res) => {
    try {
        const { token, name, password } = req.body;

        if (!token || typeof token !== "string" || token.length > 512) {
            return res.status(400).json({
                success: false,
                message: "A valid invitation token is required."
            });
        }

        if (!name || !password || typeof name !== "string" || typeof password !== "string") {
            return res.status(400).json({
                success: false,
                message: "Name and password are required."
            });
        }

        const trimmedName = name.trim();
        if (trimmedName.length === 0 || trimmedName.length > 100) {
            return res.status(400).json({
                success: false,
                message: "Name must be between 1 and 100 characters"
            });
        }

        if (/[<>]/.test(trimmedName)) {
            return res.status(400).json({
                success: false,
                message: "Name contains invalid characters"
            });
        }

        const passwordError = validatePassword(password);
        if (passwordError) {
            return res.status(400).json({
                success: false,
                message: passwordError
            });
        }

        const invitation = await Invitation.findOne({
            tokenHash: hashInvitationToken(token),
            status: "pending"
        });

        if (!invitation) {
            return res.status(400).json({
                success: false,
                message: "This invitation is invalid, already used, or revoked."
            });
        }

        if (new Date(invitation.expiresAt) <= new Date()) {
            invitation.status = "expired";
            await invitation.save();
            return res.status(410).json({
                success: false,
                message: "This invitation has expired. Ask an administrator for a new one."
            });
        }

        const existingUser = await User.findOne({ email: invitation.email });
        if (existingUser) {
            return res.status(409).json({
                success: false,
                message: "An account with this email already exists. Sign in instead."
            });
        }

        const hashedPassword = await bcrypt.hash(password, BCRYPT_ROUNDS);
        const newUser = await User.create({
            name: trimmedName,
            email: invitation.email,
            password: hashedPassword,
            role: invitation.role === "admin" ? "admin" : "user",
            isActive: true,
            isDemo: false,
            // Receiving the invitation at this address proves control of it.
            emailVerified: true
        });

        // Claim the invitation only after the user is created. The conditional
        // update makes a double-accept race fail cleanly; the loser's account
        // is removed again so it cannot be used.
        const claimed = await Invitation.findOneAndUpdate(
            { _id: invitation._id, status: "pending" },
            {
                $set: {
                    status: "accepted",
                    acceptedAt: new Date(),
                    acceptedBy: newUser._id
                }
            },
            { returnDocument: "after" }
        );

        if (!claimed) {
            await User.deleteOne({ _id: newUser._id });
            return res.status(409).json({
                success: false,
                message: "This invitation has already been used."
            });
        }

        await recordAuditEvent({
            req,
            event: "invitation.accepted",
            actor: newUser,
            target: newUser,
            metadata: {
                invitationId: String(invitation._id),
                role: newUser.role,
                invitedBy: invitation.invitedByEmail
            }
        });

        const accessToken = signToken(newUser);
        const refreshToken = await issueRefreshToken(newUser, req);
        res.cookie(COOKIE_NAME, refreshToken, getRefreshCookieOptions());

        res.status(201).json({
            success: true,
            message: "Invitation accepted. Your account is ready.",
            token: accessToken,
            user: serializeUser(newUser)
        });

    } catch (error) {
        console.error("Accept Invitation Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 12. GET USER PROFILE (PROTECTED ROUTE)
const getProfile = async (req, res) => {
    try {
        const userId = req.user.id;

        if (!mongoose.Types.ObjectId.isValid(userId)) {
            return res.status(401).json({
                success: false,
                message: "Session expired or invalid token. Please sign in again."
            });
        }

        const user = await User.findById(userId).lean();

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        res.status(200).json({
            success: true,
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                role: user.role || "user",
                isActive: user.isActive !== false,
                isDemo: Boolean(user.isDemo),
                emailVerified: user.emailVerified !== false,
                created_at: user.createdAt,
                lastLogin: user.lastLogin,
                lastLoginIp: user.lastLoginIp,
                lastLoginDevice: user.lastLoginDevice
            }
        });

    } catch (error) {
        console.error("Profile Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 13. UPDATE PROFILE (PROTECTED ROUTE)
const updateProfile = async (req, res) => {
    try {
        const userId = req.user.id;
        const { name } = req.body;

        if (!name || typeof name !== "string") {
            return res.status(400).json({
                success: false,
                message: "Valid name is required"
            });
        }

        const trimmedName = name.trim();
        if (trimmedName.length === 0 || trimmedName.length > 100) {
            return res.status(400).json({
                success: false,
                message: "Name must be between 1 and 100 characters"
            });
        }

        // Reject HTML delimiters at the boundary. Client output escaping is
        // still applied everywhere this name is rendered.
        if (/[<>]/.test(trimmedName)) {
            return res.status(400).json({
                success: false,
                message: "Name contains invalid characters"
            });
        }

        const user = await User.findById(userId);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        user.name = trimmedName;
        await user.save();

        res.status(200).json({
            success: true,
            message: "Profile updated successfully",
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                role: user.role || "user",
                emailVerified: user.emailVerified !== false
            }
        });

    } catch (error) {
        console.error("Update Profile Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 14. CHANGE PASSWORD (PROTECTED ROUTE)
const changePassword = async (req, res) => {
    try {
        const userId = req.user.id;
        const { currentPassword, newPassword } = req.body;

        if (!currentPassword || !newPassword) {
            return res.status(400).json({
                success: false,
                message: "Current password and new password are required"
            });
        }

        if (typeof currentPassword !== "string" || typeof newPassword !== "string") {
            return res.status(400).json({
                success: false,
                message: "Invalid input types"
            });
        }

        const passwordError = validatePassword(newPassword);
        if (passwordError) {
            return res.status(400).json({
                success: false,
                message: passwordError
            });
        }

        const user = await User.findById(userId).select("+password");
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        if (!user.password) {
            return res.status(400).json({
                success: false,
                message: "Unable to verify the current password. Please reset your password."
            });
        }

        const isCurrentCorrect = await bcrypt.compare(currentPassword, user.password);
        if (!isCurrentCorrect) {
            return res.status(401).json({
                success: false,
                message: "Current password is incorrect"
            });
        }

        const isSame = await bcrypt.compare(newPassword, user.password);
        if (isSame) {
            return res.status(400).json({
                success: false,
                message: "New password must be different from current password"
            });
        }

        // Increment tokenVersion to invalidate every previously issued access
        // token, revoke all refresh sessions, then hand the current client a
        // fresh pair so it stays signed in.
        user.password = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
        user.tokenVersion = (user.tokenVersion || 0) + 1;
        await user.save();

        await revokeAllRefreshTokensForUser(user._id);
        const token = signToken(user);
        const refreshToken = await issueRefreshToken(user, req);

        res.cookie(COOKIE_NAME, refreshToken, getRefreshCookieOptions());

        await recordAuditEvent({
            req,
            event: "auth.password_changed",
            actor: user
        });

        res.status(200).json({
            success: true,
            message: "Password changed successfully! Other sessions have been signed out.",
            token,
            user: serializeUser(user)
        });

    } catch (error) {
        console.error("Change Password Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 15. LIST ACTIVE DEVICES / SESSIONS (PROTECTED ROUTE)
const getSessions = async (req, res) => {
    try {
        const userId = req.user.id;
        const user = await User.findById(userId).select("lastLogin lastLoginIp lastLoginDevice loginHistory").lean();

        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const presentedToken = req.cookies ? req.cookies[COOKIE_NAME] : null;
        const presentedHash = presentedToken ? hashRefreshToken(presentedToken) : null;
        const activeRecords = await listActiveRefreshTokensForUser(userId);

        const sessions = activeRecords.map((record) => ({
            id: String(record._id),
            device: record.userAgent || "Browser",
            ip: record.createdByIp || "unknown",
            createdAt: record.sessionStartedAt || record.createdAt,
            lastUsedAt: record.lastUsedAt || record.createdAt,
            expiresAt: record.expiresAt,
            current: Boolean(presentedHash && record.tokenHash === presentedHash)
        }));

        const currentRecord =
            sessions.find((session) => session.current) ||
            sessions[0] ||
            null;

        // trust proxy is configured in server.js, so req.ip is the client IP
        // (not a spoofable raw X-Forwarded-For header).
        const clientIp = req.ip || "unknown";
        const clientDevice = req.headers["user-agent"] ? req.headers["user-agent"].substring(0, 80) : "Browser";

        res.status(200).json({
            success: true,
            currentSession: {
                ip: clientIp,
                device: clientDevice,
                activeSince: user.lastLogin || new Date(),
                sessionId: currentRecord ? currentRecord.id : null
            },
            sessions,
            history: user.loginHistory || []
        });

    } catch (error) {
        console.error("Get Sessions Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 16. REVOKE ONE DEVICE SESSION (PROTECTED ROUTE)
const revokeSession = async (req, res) => {
    try {
        const userId = req.user.id;
        const { id } = req.params;

        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({
                success: false,
                message: "Invalid session ID"
            });
        }

        const presentedToken = req.cookies ? req.cookies[COOKIE_NAME] : null;
        const presentedHash = presentedToken ? hashRefreshToken(presentedToken) : null;

        const revoked = await revokeRefreshTokenById(userId, id);
        if (!revoked) {
            return res.status(404).json({
                success: false,
                message: "Session not found or already revoked."
            });
        }

        const wasCurrent = Boolean(presentedHash && revoked.tokenHash === presentedHash);
        if (wasCurrent) {
            res.clearCookie(COOKIE_NAME, getClearRefreshCookieOptions());
        }

        await recordAuditEvent({
            req,
            event: "auth.session_revoked",
            actor: req.user,
            metadata: { sessionId: String(revoked._id), current: wasCurrent }
        });

        res.status(200).json({
            success: true,
            message: wasCurrent
                ? "Current session revoked. Please sign in again."
                : "Device signed out successfully.",
            current: wasCurrent
        });

    } catch (error) {
        console.error("Revoke Session Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

// 17. REVOKE ALL OTHER DEVICE SESSIONS (PROTECTED ROUTE)
const revokeOtherSessions = async (req, res) => {
    try {
        const userId = req.user.id;
        const presentedToken = req.cookies ? req.cookies[COOKIE_NAME] : null;

        const result = presentedToken
            ? await revokeOtherRefreshTokensForUser(userId, presentedToken)
            : await revokeAllRefreshTokensForUser(userId);

        await recordAuditEvent({
            req,
            event: "auth.other_sessions_revoked",
            actor: req.user,
            metadata: { revokedCount: result.modifiedCount || result.nModified || 0 }
        });

        res.status(200).json({
            success: true,
            message: "All other sessions have been signed out.",
            revokedCount: result.modifiedCount || result.nModified || 0
        });

    } catch (error) {
        console.error("Revoke Other Sessions Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error"
        });
    }
};

module.exports = {
    register,
    login,
    refreshSession,
    logout,
    forgotPassword,
    verifyOtp,
    resetPassword,
    verifyEmail,
    resendVerification,
    getInvitation,
    acceptInvitation,
    getProfile,
    updateProfile,
    changePassword,
    getSessions,
    revokeSession,
    revokeOtherSessions
};
