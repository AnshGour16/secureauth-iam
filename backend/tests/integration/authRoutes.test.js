const request = require("supertest");
const mongoose = require("mongoose");

// Integration tests must never send real email. The mock also gives the suite
// access to the one-time code that would otherwise only exist in the message.
jest.mock("../../utils/sendEmail", () => jest.fn().mockResolvedValue({ success: true, mode: "test" }));

const app = require("../../server");
const sendEmail = require("../../utils/sendEmail");
const User = require("../../models/User");
const OtpToken = require("../../models/OtpToken");
const RefreshToken = require("../../models/RefreshToken");
const AuditLog = require("../../models/AuditLog");
const EmailVerificationToken = require("../../models/EmailVerificationToken");
const Invitation = require("../../models/Invitation");
const { hashOtp } = require("../../utils/otp");

/**
 * These tests require a disposable MongoDB database.
 *
 * They are skipped unless BOTH of these are set:
 *   RUN_INTEGRATION_TESTS=true
 *   MONGO_URI_TEST=mongodb://127.0.0.1:27017/secureauth_test
 *
 * They never read MONGO_URI, so `npm test` cannot accidentally touch the
 * production Atlas cluster.
 */
const testMongoUri = process.env.MONGO_URI_TEST;
const runIntegration = process.env.RUN_INTEGRATION_TESTS === "true" && Boolean(testMongoUri);

(runIntegration ? describe : describe.skip)("Integration Tests: Auth Routes (/api/auth)", () => {
    jest.setTimeout(30000);
    const timestamp = Date.now();
    const testUser = {
        name: "Test Runner",
        email: `test_tdd_${timestamp}@example.com`,
        password: "InitialPassword123!"
    };
    const refreshUser = {
        name: "Refresh Runner",
        email: `refresh_${timestamp}@example.com`,
        password: "RefreshPass123!"
    };
    const newPassword = "NewUpdatedPassword456!";
    let authToken = "";
    let generatedOtp = "";

    const latestOtpFromEmail = () => {
        for (let i = sendEmail.mock.calls.length - 1; i >= 0; i -= 1) {
            const message = sendEmail.mock.calls[i][0] || {};
            if (String(message.subject || "").includes("Password Reset")) {
                const match = String(message.text || "").match(/(\d{6})/);
                if (match) return match[1];
            }
        }
        return "";
    };

    const cleanupTestData = async () => {
        const users = await User.find({
            email: { $in: [testUser.email, refreshUser.email] }
        }).select("_id").lean();
        const userIds = users.map((entry) => entry._id);

        await Promise.all([
            OtpToken.deleteMany({ user: { $in: userIds } }),
            RefreshToken.deleteMany({ user: { $in: userIds } }),
            EmailVerificationToken.deleteMany({ user: { $in: userIds } }),
            Invitation.deleteMany({ invitedBy: { $in: userIds } }),
            // The model blocks delete middleware by design, so cleanup uses the
            // underlying collection for this disposable test database only.
            AuditLog.collection.deleteMany({
                $or: [{ actor: { $in: userIds } }, { target: { $in: userIds } }]
            })
        ]);

        await User.deleteMany({ email: { $in: [testUser.email, refreshUser.email] } });
    };

    beforeAll(async () => {
        if (mongoose.connection.readyState !== 1) {
            await mongoose.connect(testMongoUri, {
                serverSelectionTimeoutMS: 5000,
                // mongodb@7.7 loads `os` with a dynamic import. Jest's CommonJS
                // runtime rejects that, so the handshake goes out without driver
                // metadata and the server refuses it (error 183). Supplying the
                // adapter keeps this suite running against a real MongoDB.
                runtimeAdapters: { os: require("os") }
            });
        }
        await cleanupTestData();
        sendEmail.mockClear();
    }, 30000);

    afterAll(async () => {
        await cleanupTestData();
        await mongoose.connection.close();
    }, 20000);

    describe("1. POST /api/auth/register", () => {
        it("returns 400 if required fields are missing", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({ name: "Incomplete" });

            expect(res.statusCode).toBe(400);
            expect(res.body.success).toBe(false);
            expect(res.body.message).toBe("All fields are required");
        });

        it("returns 400 if email is invalid", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({ name: testUser.name, email: "invalid-email-address", password: testUser.password });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Please provide a valid email address");
        });

        it("returns 400 if the password does not meet the server-side policy", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({ name: testUser.name, email: testUser.email, password: "123" });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Password must be at least 8 characters long");
        });

        it("rejects names containing HTML delimiters", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({
                    name: "<img src=x onerror=alert(1)>",
                    email: `xss_${timestamp}@example.com`,
                    password: "ValidPassword123!"
                });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Name contains invalid characters");
        });

        it("ignores a role:admin payload and creates a standard user", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({ ...testUser, role: "admin" });

            expect(res.statusCode).toBe(201);
            expect(res.body.success).toBe(true);
            expect(res.body.role).toBe("user");
            // Verification defaults to off outside production unless forced.
            expect(res.body.verificationRequired).toBe(false);
            expect(res.body.emailVerified).toBe(true);

            const dbUser = await User.findOne({ email: testUser.email });
            expect(dbUser).not.toBeNull();
            expect(dbUser.role).toBe("user");
            expect(dbUser.emailVerified).toBe(true);
        });

        it("returns 409 if the email is already registered", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send(testUser);

            expect(res.statusCode).toBe(409);
            expect(res.body.message).toBe("Email already registered");
        });
    });

    describe("2. POST /api/auth/login", () => {
        it("returns 400 if credentials are missing", async () => {
            const res = await request(app)
                .post("/api/auth/login")
                .send({ email: testUser.email });

            expect(res.statusCode).toBe(400);
            expect(res.body.success).toBe(false);
        });

        it("returns 401 if the password is incorrect", async () => {
            const res = await request(app)
                .post("/api/auth/login")
                .send({ email: testUser.email, password: "wrong_password_xyz" });

            expect(res.statusCode).toBe(401);
            expect(res.body.message).toBe("Invalid email or password");
        });

        it("returns 401 for a nonexistent email", async () => {
            const res = await request(app)
                .post("/api/auth/login")
                .send({ email: "nonexistent_random_user@domain.com", password: "somePassword" });

            expect(res.statusCode).toBe(401);
            expect(res.body.success).toBe(false);
        });

        it("logs in successfully and returns a JWT with tokenVersion", async () => {
            const res = await request(app)
                .post("/api/auth/login")
                .send({ email: testUser.email, password: testUser.password });

            expect(res.statusCode).toBe(200);
            expect(res.body.token).toBeDefined();
            expect(res.body.user.email).toBe(testUser.email.toLowerCase());
            expect(res.body.user.isDemo).toBe(false);

            const decoded = require("jsonwebtoken").decode(res.body.token);
            expect(decoded.tokenVersion).toBe(0);

            authToken = res.body.token;
        });
    });

    describe("3. GET /api/auth/profile (protected)", () => {
        it("returns 401 without a Bearer token", async () => {
            const res = await request(app).get("/api/auth/profile");
            expect(res.statusCode).toBe(401);
        });

        it("returns the profile for a valid token", async () => {
            const res = await request(app)
                .get("/api/auth/profile")
                .set("Authorization", `Bearer ${authToken}`);

            expect(res.statusCode).toBe(200);
            expect(res.body.user.email).toBe(testUser.email.toLowerCase());
            expect(res.body.user.name).toBe(testUser.name);
        });
    });

    describe("4. Password recovery", () => {
        it("rejects malformed email addresses before looking up an account", async () => {
            const res = await request(app)
                .post("/api/auth/forgot-password")
                .send({ email: "not-an-email" });

            expect(res.statusCode).toBe(400);
            expect(res.body.success).toBe(false);
            expect(res.body.message).toBe("Please provide a valid email address");
        });

        it("returns the same generic response for unknown emails (no enumeration)", async () => {
            const res = await request(app)
                .post("/api/auth/forgot-password")
                .send({ email: "notfound_nobody@example.com" });

            expect(res.statusCode).toBe(200);
            expect(res.body.success).toBe(true);
            expect(res.body.message).toContain("If an account exists");
            expect(res.body.devOtp).toBeUndefined();
        });

        it("stores only a hashed OTP with a 10-minute expiry", async () => {
            const res = await request(app)
                .post("/api/auth/forgot-password")
                .send({ email: testUser.email });

            expect(res.statusCode).toBe(200);

            generatedOtp = latestOtpFromEmail();
            expect(generatedOtp).toMatch(/^\d{6}$/);

            const dbUser = await User.findOne({ email: testUser.email });
            const otpRecord = await OtpToken.findOne({
                user: dbUser._id,
                consumedAt: null
            }).sort({ createdAt: -1 });

            expect(otpRecord).not.toBeNull();
            expect(otpRecord.tokenHash).toBe(hashOtp(dbUser._id, generatedOtp));
            expect(otpRecord.tokenHash).not.toBe(generatedOtp);
            expect(new Date(otpRecord.expiresAt).getTime()).toBeGreaterThan(Date.now());

            // The user document no longer carries any OTP fields.
            expect(dbUser.otp).toBeUndefined();
            expect(dbUser.otpExpiresAt).toBeUndefined();
        });

        it("rejects an incorrect OTP", async () => {
            const res = await request(app)
                .post("/api/auth/verify-otp")
                .send({ email: testUser.email, otp: "000000" });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Invalid OTP code");
        });

        it("accepts the correct OTP", async () => {
            const res = await request(app)
                .post("/api/auth/verify-otp")
                .send({ email: testUser.email, otp: generatedOtp });

            expect(res.statusCode).toBe(200);
            expect(res.body.message).toBe("OTP verified successfully");
        });

        it("enforces the password policy on reset", async () => {
            const res = await request(app)
                .post("/api/auth/reset-password")
                .send({ email: testUser.email, otp: generatedOtp, newPassword: "short" });

            expect(res.statusCode).toBe(400);
            expect(res.body.success).toBe(false);
        });

        it("resets the password, consumes the OTP, and bumps tokenVersion", async () => {
            const before = await User.findOne({ email: testUser.email });

            const res = await request(app)
                .post("/api/auth/reset-password")
                .send({ email: testUser.email, otp: generatedOtp, newPassword });

            expect(res.statusCode).toBe(200);
            expect(res.body.message).toContain("Password reset successfully");

            const dbUser = await User.findOne({ email: testUser.email });
            expect(dbUser.tokenVersion).toBe((before.tokenVersion || 0) + 1);

            const consumed = await OtpToken.findOne({
                user: dbUser._id
            }).sort({ createdAt: -1 });
            expect(consumed).not.toBeNull();
            expect(consumed.consumedAt).toBeInstanceOf(Date);

            const oldLogin = await request(app)
                .post("/api/auth/login")
                .send({ email: testUser.email, password: testUser.password });
            expect(oldLogin.statusCode).toBe(401);

            const newLogin = await request(app)
                .post("/api/auth/login")
                .send({ email: testUser.email, password: newPassword });
            expect(newLogin.statusCode).toBe(200);
        });

        it("invalidates the token issued before the password reset", async () => {
            const res = await request(app)
                .get("/api/auth/profile")
                .set("Authorization", `Bearer ${authToken}`);

            expect(res.statusCode).toBe(401);
            expect(res.body.message).toBe("Session has been revoked. Please sign in again.");
        });

        it("keeps the response generic and audits a failed email delivery", async () => {
            const originalNodeEnv = process.env.NODE_ENV;
            process.env.NODE_ENV = "production";

            try {
                sendEmail.mockRejectedValueOnce(
                    Object.assign(new Error("SMTP unavailable"), {
                        code: "ECONNECTION",
                        responseCode: 421,
                        attempts: 3
                    })
                );

                const res = await request(app)
                    .post("/api/auth/forgot-password")
                    .send({ email: testUser.email });

                expect(res.statusCode).toBe(200);
                expect(res.body.success).toBe(true);
                expect(res.body.message).toContain("If an account exists");
                expect(res.body.devOtp).toBeUndefined();
            } finally {
                process.env.NODE_ENV = originalNodeEnv;
            }

            const dbUser = await User.findOne({ email: testUser.email });
            const failure = await AuditLog.findOne({
                event: "auth.password_reset_email_failed",
                actor: dbUser._id
            }).sort({ createdAt: -1 });

            expect(failure).not.toBeNull();
            expect(failure.status).toBe("failure");
            expect(failure.metadata).toEqual(
                expect.objectContaining({
                    channel: "email",
                    failureCode: "ECONNECTION",
                    responseCode: 421,
                    attempts: 3
                })
            );
        });
    });

    describe("5. Security edge cases", () => {
        it("rejects names over 100 characters", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({
                    name: "A".repeat(101),
                    email: `overflow_${timestamp}@example.com`,
                    password: "ValidPassword123!"
                });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Name cannot exceed 100 characters");
        });

        it("rejects passwords over 128 characters", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({
                    name: "Valid Name",
                    email: `overflow_pass_${timestamp}@example.com`,
                    password: "A".repeat(129)
                });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Password cannot exceed 128 characters");
        });

        it("rejects non-string registration fields (NoSQL injection)", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({
                    name: { $gt: "" },
                    email: `nosql_${timestamp}@example.com`,
                    password: "ValidPassword123!"
                });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Invalid input types");
        });

        it("rejects non-string login fields (NoSQL injection)", async () => {
            const res = await request(app)
                .post("/api/auth/login")
                .send({ email: { $gt: "" }, password: "ValidPassword123!" });

            expect(res.statusCode).toBe(400);
            expect(res.body.message).toBe("Invalid input types");
        });

        it("invalidates the OTP after 5 consecutive failures", async () => {
            await request(app)
                .post("/api/auth/forgot-password")
                .send({ email: testUser.email });

            const validOtp = latestOtpFromEmail();
            expect(validOtp).toMatch(/^\d{6}$/);

            for (let i = 0; i < 4; i++) {
                const failRes = await request(app)
                    .post("/api/auth/verify-otp")
                    .send({ email: testUser.email, otp: "000000" });
                expect(failRes.statusCode).toBe(400);
                expect(failRes.body.message).toBe("Invalid OTP code");
            }

            const lockoutRes = await request(app)
                .post("/api/auth/verify-otp")
                .send({ email: testUser.email, otp: "000000" });
            expect(lockoutRes.statusCode).toBe(400);
            expect(lockoutRes.body.message).toContain("Too many failed attempts");

            const dbUser = await User.findOne({ email: testUser.email });
            const lockedRecord = await OtpToken.findOne({
                user: dbUser._id
            }).sort({ createdAt: -1 });
            expect(lockedRecord.consumedAt).toBeInstanceOf(Date);

            const postLockRes = await request(app)
                .post("/api/auth/verify-otp")
                .send({ email: testUser.email, otp: validOtp });
            expect(postLockRes.statusCode).toBe(400);
            expect(postLockRes.body.message).toContain("OTP has expired");
        });
    });

    describe("6. Refresh sessions and logout", () => {
        const agent = request.agent(app);
        let firstCookie = "";
        let latestCookie = "";

        const refreshCookieFrom = (headers = {}) => {
            const setCookie = headers["set-cookie"] || [];
            const header = setCookie.find((value) => value.startsWith("refreshToken="));
            if (!header) return "";
            const pair = header.split(";")[0];
            latestCookie = pair;
            return pair;
        };

        beforeAll(async () => {
            await User.deleteMany({ email: refreshUser.email });
            const res = await request(app)
                .post("/api/auth/register")
                .send(refreshUser);
            expect(res.statusCode).toBe(201);
        });

        afterAll(async () => {
            await User.deleteMany({ email: refreshUser.email });
        });

        it("login sets an httpOnly refresh cookie and keeps the token out of the body", async () => {
            const res = await agent
                .post("/api/auth/login")
                .send({ email: refreshUser.email, password: refreshUser.password });

            expect(res.statusCode).toBe(200);
            expect(res.body.token).toBeDefined();
            expect(res.body.refreshToken).toBeUndefined();

            const setCookie = res.headers["set-cookie"] || [];
            const cookie = setCookie.find((value) => value.startsWith("refreshToken="));
            expect(cookie).toBeDefined();
            expect(cookie).toContain("HttpOnly");
            expect(cookie).toContain("Path=/api/auth");
            expect(cookie).toContain("SameSite=Strict");

            const firstCookieResponse = refreshCookieFrom(res.headers);
            firstCookie = firstCookieResponse;
            expect(firstCookieResponse).not.toBe("");
        });

        it("rotates the cookie, returns a working access token, and replaces the value", async () => {
            const before = latestCookie;
            const res = await agent.post("/api/auth/refresh");

            expect(res.statusCode).toBe(200);
            expect(res.body.token).toBeDefined();
            expect(res.body.user.email).toBe(refreshUser.email.toLowerCase());

            const rotated = refreshCookieFrom(res.headers);
            expect(rotated).not.toBe("");
            expect(rotated).not.toBe(before);

            const profile = await request(app)
                .get("/api/auth/profile")
                .set("Authorization", `Bearer ${res.body.token}`);
            expect(profile.statusCode).toBe(200);
            expect(profile.body.user.email).toBe(refreshUser.email.toLowerCase());
        });

        it("rejects a replayed refresh token", async () => {
            const res = await request(app)
                .post("/api/auth/refresh")
                .set("Cookie", firstCookie);

            expect(res.statusCode).toBe(401);
        });

        it("keeps the newly rotated session usable during the grace window", async () => {
            const res = await agent.post("/api/auth/refresh");

            expect(res.statusCode).toBe(200);
            expect(res.body.token).toBeDefined();
            latestCookie = refreshCookieFrom(res.headers);
        });

        it("rejects refresh without a cookie", async () => {
            const res = await request(app).post("/api/auth/refresh");

            expect(res.statusCode).toBe(401);
        });

        it("logout revokes the session and clears the cookie", async () => {
            const res = await agent.post("/api/auth/logout");

            expect(res.statusCode).toBe(200);
            const setCookie = res.headers["set-cookie"] || [];
            expect(setCookie.some((value) => value.includes("refreshToken=;"))).toBe(true);
        });

        it("rejects refresh after logout", async () => {
            const res = await request(app)
                .post("/api/auth/refresh")
                .set("Cookie", latestCookie);

            expect(res.statusCode).toBe(401);
        });
    });
});
