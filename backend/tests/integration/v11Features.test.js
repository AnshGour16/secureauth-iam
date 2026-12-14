const request = require("supertest");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");

// Never deliver real email from tests. The mock also exposes the token that
// would otherwise only exist inside the message body.
jest.mock("../../utils/sendEmail", () => jest.fn().mockResolvedValue({ success: true, mode: "test" }));

const app = require("../../server");
const sendEmail = require("../../utils/sendEmail");
const User = require("../../models/User");
const Invitation = require("../../models/Invitation");
const EmailVerificationToken = require("../../models/EmailVerificationToken");
const OtpToken = require("../../models/OtpToken");
const RefreshToken = require("../../models/RefreshToken");
const AuditLog = require("../../models/AuditLog");

const testMongoUri = process.env.MONGO_URI_TEST;
const runIntegration = process.env.RUN_INTEGRATION_TESTS === "true" && Boolean(testMongoUri);

(runIntegration ? describe : describe.skip)("Integration Tests: v1.1 features", () => {
    jest.setTimeout(45000);

    const timestamp = Date.now();
    const adminEmail = `v11_admin_${timestamp}@example.com`;
    const unverifiedEmail = `v11_unverified_${timestamp}@example.com`;
    const inviteEmail = `v11_invite_${timestamp}@example.com`;
    const sessionEmail = `v11_session_${timestamp}@example.com`;
    const allEmails = [adminEmail, unverifiedEmail, inviteEmail, sessionEmail];
    const adminPassword = "AdminPass123!";
    const newAccountPassword = "InvitedPass123!";

    let adminToken = "";
    const originalVerificationFlag = process.env.EMAIL_VERIFICATION_REQUIRED;

    const messageFor = (to, subjectPart) => {
        for (let i = sendEmail.mock.calls.length - 1; i >= 0; i -= 1) {
            const message = sendEmail.mock.calls[i][0] || {};
            if (
                String(message.to || "").toLowerCase() === String(to).toLowerCase() &&
                String(message.subject || "").includes(subjectPart)
            ) {
                return message;
            }
        }
        return null;
    };

    const tokenFromMessage = (message, path) => {
        if (!message) return "";
        const pattern = new RegExp(`${path.replace(/[/?]/g, "\\$&")}\\?token=([A-Za-z0-9_-]+)`);
        const match = String(message.text || "").match(pattern);
        return match ? match[1] : "";
    };

    const cleanupTestData = async () => {
        const users = await User.find({ email: { $in: allEmails } }).select("_id").lean();
        const userIds = users.map((entry) => entry._id);

        await Promise.all([
            OtpToken.deleteMany({ user: { $in: userIds } }),
            EmailVerificationToken.deleteMany({ user: { $in: userIds } }),
            Invitation.deleteMany({ email: { $in: allEmails } }),
            RefreshToken.deleteMany({ user: { $in: userIds } }),
            // Model-level mutations are blocked by design; direct collection
            // access is limited to disposable test cleanup.
            AuditLog.collection.deleteMany({
                $or: [
                    { actor: { $in: userIds } },
                    { target: { $in: userIds } },
                    { actorEmail: { $in: allEmails } },
                    { targetEmail: { $in: allEmails } }
                ]
            })
        ]);

        await User.deleteMany({ email: { $in: allEmails } });
    };

    const login = (email, password, agent = null) => {
        const runner = agent || request(app);
        return runner.post("/api/auth/login").send({ email, password });
    };

    beforeAll(async () => {
        if (mongoose.connection.readyState !== 1) {
            await mongoose.connect(testMongoUri, {
                serverSelectionTimeoutMS: 5000,
                runtimeAdapters: { os: require("os") }
            });
        }

        process.env.EMAIL_VERIFICATION_REQUIRED = "true";
        await cleanupTestData();
        sendEmail.mockClear();

        const hashedPassword = await bcrypt.hash(adminPassword, 12);
        await User.create({
            name: "v1.1 Admin",
            email: adminEmail,
            password: hashedPassword,
            role: "admin",
            emailVerified: true,
            isDemo: false
        });

        const loginRes = await login(adminEmail, adminPassword);
        expect(loginRes.statusCode).toBe(200);
        adminToken = loginRes.body.token;
    });

    afterAll(async () => {
        await cleanupTestData();

        if (originalVerificationFlag === undefined) {
            delete process.env.EMAIL_VERIFICATION_REQUIRED;
        } else {
            process.env.EMAIL_VERIFICATION_REQUIRED = originalVerificationFlag;
        }

        await mongoose.connection.close();
    });

    describe("Email verification", () => {
        it("creates an unverified account and emails a hashed link", async () => {
            const res = await request(app)
                .post("/api/auth/register")
                .send({
                    name: "Unverified User",
                    email: unverifiedEmail,
                    password: "VerifyPass123!"
                });

            expect(res.statusCode).toBe(201);
            expect(res.body.verificationRequired).toBe(true);
            expect(res.body.emailVerified).toBe(false);

            const dbUser = await User.findOne({ email: unverifiedEmail });
            expect(dbUser.emailVerified).toBe(false);

            const record = await EmailVerificationToken.findOne({ user: dbUser._id });
            expect(record).not.toBeNull();
            expect(record.tokenHash).toMatch(/^[a-f0-9]{64}$/);

            const message = messageFor(unverifiedEmail, "Verify your SecureAuth email");
            expect(message).not.toBeNull();
            expect(message.text).toContain("/verify-email?token=");
        });

        it("refuses login until the address is verified", async () => {
            const res = await login(unverifiedEmail, "VerifyPass123!");

            expect(res.statusCode).toBe(403);
            expect(res.body.code).toBe("EMAIL_NOT_VERIFIED");
            expect(res.body.email).toBe(unverifiedEmail);
        });

        it("consumes the link, marks the account verified, and allows login", async () => {
            const message = messageFor(unverifiedEmail, "Verify your SecureAuth email");
            const token = tokenFromMessage(message, "/verify-email");
            expect(token).not.toBe("");

            const verifyRes = await request(app)
                .post("/api/auth/verify-email")
                .send({ token });

            expect(verifyRes.statusCode).toBe(200);

            const dbUser = await User.findOne({ email: unverifiedEmail });
            expect(dbUser.emailVerified).toBe(true);

            const reuseRes = await request(app)
                .post("/api/auth/verify-email")
                .send({ token });
            expect(reuseRes.statusCode).toBe(400);

            const loginRes = await login(unverifiedEmail, "VerifyPass123!");
            expect(loginRes.statusCode).toBe(200);
        });

        it("returns a generic response when resending to an unknown address", async () => {
            const res = await request(app)
                .post("/api/auth/resend-verification")
                .send({ email: `nobody_${timestamp}@example.com` });

            expect(res.statusCode).toBe(200);
            expect(res.body.success).toBe(true);
            expect(res.body.message).toContain("If an unverified account exists");
        });
    });

    describe("Admin invitations", () => {
        let invitationToken = "";

        it("creates an invitation and emails an acceptance link", async () => {
            const res = await request(app)
                .post("/api/admin/invitations")
                .set("Authorization", `Bearer ${adminToken}`)
                .send({ email: inviteEmail, role: "admin" });

            expect(res.statusCode).toBe(201);
            expect(res.body.invitation.status).toBe("pending");

            const dbInvite = await Invitation.findOne({ email: inviteEmail });
            expect(dbInvite).not.toBeNull();
            expect(dbInvite.tokenHash).toMatch(/^[a-f0-9]{64}$/);

            const message = messageFor(inviteEmail, "invited");
            invitationToken = tokenFromMessage(message, "/accept-invite");
            expect(invitationToken).not.toBe("");
        });

        it("exposes only the invitation metadata to the token holder", async () => {
            const res = await request(app)
                .get(`/api/auth/invitation?token=${encodeURIComponent(invitationToken)}`);

            expect(res.statusCode).toBe(200);
            expect(res.body.invitation.email).toBe(inviteEmail);
            expect(res.body.invitation.role).toBe("admin");
            expect(res.body.invitation.password).toBeUndefined();
        });

        it("accepts the invitation, creates an admin, and signs the user in", async () => {
            const res = await request(app)
                .post("/api/auth/accept-invite")
                .send({
                    token: invitationToken,
                    name: "Invited Admin",
                    password: newAccountPassword
                });

            expect(res.statusCode).toBe(201);
            expect(res.body.token).toBeDefined();
            expect(res.body.user.role).toBe("admin");
            expect(res.body.user.emailVerified).toBe(true);

            const dbUser = await User.findOne({ email: inviteEmail });
            expect(dbUser.role).toBe("admin");
            expect(dbUser.isDemo).toBe(false);

            const claimed = await Invitation.findOne({ email: inviteEmail });
            expect(claimed.status).toBe("accepted");
            expect(claimed.acceptedBy.toString()).toBe(dbUser._id.toString());

            const reuse = await request(app)
                .post("/api/auth/accept-invite")
                .send({
                    token: invitationToken,
                    name: "Invited Admin",
                    password: newAccountPassword
                });
            expect(reuse.statusCode).toBe(400);

            const loginRes = await login(inviteEmail, newAccountPassword);
            expect(loginRes.statusCode).toBe(200);
        });

        it("lists the accepted invitation for administrators", async () => {
            const res = await request(app)
                .get("/api/admin/invitations")
                .set("Authorization", `Bearer ${adminToken}`);

            expect(res.statusCode).toBe(200);
            const invitation = res.body.invitations.find((entry) => entry.email === inviteEmail);
            expect(invitation).toBeDefined();
            expect(invitation.status).toBe("accepted");
        });
    });

    describe("Immutable audit log", () => {
        it("records authentication and administrative events", async () => {
            const res = await request(app)
                .get("/api/admin/audit-logs")
                .set("Authorization", `Bearer ${adminToken}`);

            expect(res.statusCode).toBe(200);
            const eventNames = res.body.events.map((entry) => entry.event);

            expect(eventNames).toContain("auth.login");
            expect(eventNames).toContain("admin.invitation_created");
            expect(eventNames).toContain("invitation.accepted");
        });

        it("rejects update and delete operations at the model layer", async () => {
            await expect(
                AuditLog.updateOne({ event: "auth.login" }, { $set: { status: "failure" } })
            ).rejects.toThrow(/immutable/i);

            await expect(
                AuditLog.deleteOne({ event: "auth.login" })
            ).rejects.toThrow(/immutable/i);
        });
    });

    describe("Device session management", () => {
        let firstAgent;
        let secondAgent;
        let firstToken = "";
        let secondSessionId = "";

        beforeAll(async () => {
            const hashedPassword = await bcrypt.hash("SessionPass123!", 12);
            await User.create({
                name: "Session User",
                email: sessionEmail,
                password: hashedPassword,
                role: "user",
                emailVerified: true,
                isDemo: false
            });

            firstAgent = request.agent(app);
            secondAgent = request.agent(app);

            const firstLogin = await login(sessionEmail, "SessionPass123!", firstAgent);
            expect(firstLogin.statusCode).toBe(200);
            firstToken = firstLogin.body.token;

            const secondLogin = await login(sessionEmail, "SessionPass123!", secondAgent);
            expect(secondLogin.statusCode).toBe(200);
        });

        it("lists two active devices and identifies the current one", async () => {
            const res = await firstAgent
                .get("/api/auth/sessions")
                .set("Authorization", `Bearer ${firstToken}`);

            expect(res.statusCode).toBe(200);
            expect(res.body.sessions.length).toBe(2);

            const current = res.body.sessions.filter((entry) => entry.current);
            expect(current.length).toBe(1);

            const other = res.body.sessions.find((entry) => !entry.current);
            expect(other).toBeDefined();
            secondSessionId = other.id;
        });

        it("revokes the second device and rejects its refresh cookie", async () => {
            const res = await request(app)
                .delete(`/api/auth/sessions/${secondSessionId}`)
                .set("Authorization", `Bearer ${firstToken}`);

            expect(res.statusCode).toBe(200);

            const refreshRes = await secondAgent.post("/api/auth/refresh");
            expect(refreshRes.statusCode).toBe(401);
        });

        it("revokes all remaining other sessions while keeping the current one", async () => {
            // Re-open a second session first.
            const another = request.agent(app);
            const anotherLogin = await login(sessionEmail, "SessionPass123!", another);
            expect(anotherLogin.statusCode).toBe(200);

            const res = await firstAgent
                .post("/api/auth/sessions/revoke-others")
                .set("Authorization", `Bearer ${firstToken}`);

            expect(res.statusCode).toBe(200);
            expect(res.body.revokedCount).toBeGreaterThanOrEqual(1);

            const currentRefresh = await firstAgent.post("/api/auth/refresh");
            expect(currentRefresh.statusCode).toBe(200);
        });
    });
});
