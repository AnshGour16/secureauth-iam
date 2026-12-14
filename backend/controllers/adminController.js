const mongoose = require("mongoose");
const User = require("../models/User");
const Invitation = require("../models/Invitation");
const AuditLog = require("../models/AuditLog");
const { revokeAllRefreshTokensForUser } = require("../utils/refreshToken");
const { recordAuditEvent } = require("../utils/auditLog");
const sendEmail = require("../utils/sendEmail");
const escapeHtml = require("../utils/escapeHtml");
const {
    INVITATION_TTL_MS,
    generateInvitationToken,
    hashInvitationToken,
    buildInvitationUrl
} = require("../utils/invitation");

// Escape user-supplied text before building a RegExp. Without this, input
// like ".*" or "(a+)+" becomes an expensive or unintended pattern.
const escapeRegex = (value) => String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const emailRegex = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

/**
 * Marks pending invitations whose lifetime elapsed. Called by read endpoints
 * so the UI never shows a dead invite as actionable even if no cron exists.
 */
const expireStaleInvitations = async (scope = {}) => {
    try {
        await Invitation.updateMany(
            { ...scope, status: "pending", expiresAt: { $lte: new Date() } },
            { $set: { status: "expired" } }
        );
    } catch (error) {
        console.error("Invitation expiry sweep failed:", error.message || error);
    }
};

// 1. GET SYSTEM-WIDE ADMIN STATS
const getStats = async (req, res) => {
    try {
        // Demo admins must only see demo data. Real deployments keep the full
        // picture for real admins.
        const base = req.user.isDemo ? { isDemo: true } : {};
        const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);

        const [
            totalUsers,
            activeUsers,
            inactiveUsers,
            adminCount,
            newUsers24h,
            lockedUsers,
            unverifiedUsers,
            pendingInvitations
        ] = await Promise.all([
            User.countDocuments(base),
            User.countDocuments({ ...base, isActive: { $ne: false } }),
            User.countDocuments({ ...base, isActive: false }),
            User.countDocuments({ ...base, role: "admin" }),
            User.countDocuments({ ...base, createdAt: { $gte: oneDayAgo } }),
            User.countDocuments({ ...base, lockUntil: { $gt: new Date() } }),
            User.countDocuments({ ...base, emailVerified: false }),
            Invitation.countDocuments({
                ...base,
                status: "pending",
                expiresAt: { $gt: new Date() }
            })
        ]);

        res.status(200).json({
            success: true,
            stats: {
                totalUsers,
                activeUsers,
                inactiveUsers,
                adminCount,
                newUsers24h,
                lockedUsers,
                unverifiedUsers,
                pendingInvitations
            }
        });
    } catch (error) {
        console.error("Admin GetStats Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error fetching admin statistics"
        });
    }
};

// 2. GET ALL USERS (WITH SEARCH & FILTER)
const getAllUsers = async (req, res) => {
    try {
        const { search } = req.query;
        let query = {};

        // The public demo admin only sees demo users, never real accounts.
        if (req.user.isDemo) {
            query.isDemo = true;
        }

        if (search && typeof search === "string" && search.trim().length > 0) {
            const safeSearch = escapeRegex(search.trim()).slice(0, 100);
            const regex = new RegExp(safeSearch, "i");
            query.$or = [{ name: regex }, { email: regex }];
        }

        const users = await User.find(query)
            .select("-password")
            .sort({ createdAt: -1 })
            .limit(500)
            .lean();

        res.status(200).json({
            success: true,
            count: users.length,
            users: users.map(u => ({
                id: u._id,
                name: u.name,
                email: u.email,
                role: u.role || "user",
                isActive: u.isActive !== false,
                isDemo: Boolean(u.isDemo),
                emailVerified: u.emailVerified !== false,
                isLocked: Boolean(u.lockUntil && new Date(u.lockUntil) > new Date()),
                lastLogin: u.lastLogin || null,
                lastLoginIp: u.lastLoginIp || null,
                lastLoginDevice: u.lastLoginDevice || null,
                createdAt: u.createdAt
            }))
        });
    } catch (error) {
        console.error("Admin GetAllUsers Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error fetching users"
        });
    }
};

// 3. UPDATE USER ROLE (PROMOTE / DEMOTE)
const updateUserRole = async (req, res) => {
    try {
        const { id } = req.params;
        const { role } = req.body;

        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({
                success: false,
                message: "Invalid User ID"
            });
        }

        if (!role || !["user", "admin"].includes(role)) {
            return res.status(400).json({
                success: false,
                message: "Role must be either 'user' or 'admin'"
            });
        }

        // Prevent self-demotion to avoid locking out the last admin
        if (id === req.user.id && role !== "admin") {
            return res.status(400).json({
                success: false,
                message: "You cannot demote yourself from Admin"
            });
        }

        const user = await User.findById(id);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        const previousRole = user.role || "user";
        const roleChanged = previousRole !== role;
        user.role = role;
        if (roleChanged) {
            // Invalidate the target's existing JWTs so a demotion or
            // promotion applies on their very next request.
            user.tokenVersion = (user.tokenVersion || 0) + 1;
        }
        await user.save();

        // Access tokens are rejected by tokenVersion, but refresh tokens are
        // only checked when exchanged. Revoke them so a demoted/promoted user
        // cannot silently mint a fresh access token with the old role.
        if (roleChanged) {
            await revokeAllRefreshTokensForUser(user._id);
            await recordAuditEvent({
                req,
                event: "admin.user_role_updated",
                actor: req.user,
                target: user,
                metadata: { from: previousRole, to: role }
            });
        }

        res.status(200).json({
            success: true,
            message: `User role updated to ${role}`,
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });
    } catch (error) {
        console.error("Admin UpdateRole Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error updating user role"
        });
    }
};

// 4. TOGGLE USER ACTIVE / SUSPENDED STATUS
const toggleUserStatus = async (req, res) => {
    try {
        const { id } = req.params;
        const { isActive } = req.body;

        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({
                success: false,
                message: "Invalid User ID"
            });
        }

        if (typeof isActive !== "boolean") {
            return res.status(400).json({
                success: false,
                message: "isActive must be a boolean (true or false)"
            });
        }

        // Prevent self-suspension
        if (id === req.user.id && !isActive) {
            return res.status(400).json({
                success: false,
                message: "You cannot deactivate your own administrative account"
            });
        }

        const user = await User.findById(id);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        user.isActive = isActive;
        // Any status change must invalidate outstanding tokens. This makes a
        // suspension bite immediately and keeps reactivated accounts from
        // reusing tokens issued before the suspension.
        user.tokenVersion = (user.tokenVersion || 0) + 1;
        // If re-activating, also clear any lockout
        if (isActive) {
            user.lockUntil = null;
            user.loginAttempts = 0;
        }
        await user.save();

        // Suspension and reactivation both bump tokenVersion. Refresh sessions
        // must be revoked as well, or a suspended user could keep rotating.
        await revokeAllRefreshTokensForUser(user._id);

        await recordAuditEvent({
            req,
            event: isActive ? "admin.user_activated" : "admin.user_suspended",
            actor: req.user,
            target: user
        });

        res.status(200).json({
            success: true,
            message: `User status changed to ${isActive ? "Active" : "Suspended"}`,
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                isActive: user.isActive
            }
        });
    } catch (error) {
        console.error("Admin ToggleStatus Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error updating user status"
        });
    }
};

// 5. DELETE USER
const deleteUser = async (req, res) => {
    try {
        const { id } = req.params;

        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({
                success: false,
                message: "Invalid User ID"
            });
        }

        // Prevent self-deletion
        if (id === req.user.id) {
            return res.status(400).json({
                success: false,
                message: "You cannot delete your own administrative account"
            });
        }

        const user = await User.findByIdAndDelete(id);
        if (!user) {
            return res.status(404).json({
                success: false,
                message: "User not found"
            });
        }

        // Removing the account must also remove its refresh sessions.
        await revokeAllRefreshTokensForUser(user._id);

        await recordAuditEvent({
            req,
            event: "admin.user_deleted",
            actor: req.user,
            target: user,
            metadata: { role: user.role || "user" }
        });

        res.status(200).json({
            success: true,
            message: `User '${user.email}' deleted successfully`
        });
    } catch (error) {
        console.error("Admin DeleteUser Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error deleting user"
        });
    }
};

// 6. GET IMMUTABLE SECURITY AUDIT LOGS
const getAuditLogs = async (req, res) => {
    try {
        const limitRaw = Number.parseInt(req.query.limit, 10);
        const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 200) : 100;

        const query = {};
        if (req.user.isDemo) {
            query.isDemo = true;
        }

        if (req.query.event && typeof req.query.event === "string") {
            query.event = req.query.event.slice(0, 100);
        }

        if (req.query.status && ["success", "failure", "denied"].includes(req.query.status)) {
            query.status = req.query.status;
        }

        const [events, total] = await Promise.all([
            AuditLog.find(query)
                .sort({ createdAt: -1 })
                .limit(limit)
                .lean(),
            AuditLog.countDocuments(query)
        ]);

        res.status(200).json({
            success: true,
            count: events.length,
            total,
            events: events.map((entry) => ({
                id: entry._id,
                event: entry.event,
                status: entry.status,
                userName: entry.actorName || entry.actorEmail || "System",
                userEmail: entry.actorEmail || entry.targetEmail || "",
                role: entry.actorRole || "system",
                targetEmail: entry.targetEmail || null,
                timestamp: entry.createdAt,
                ip: entry.ip,
                device: entry.userAgent || "Unknown",
                metadata: entry.metadata || null
            }))
        });
    } catch (error) {
        console.error("Admin AuditLogs Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error fetching audit logs"
        });
    }
};

// 7. CREATE ADMIN INVITATION
const createInvitation = async (req, res) => {
    try {
        const { email, role = "admin" } = req.body;

        if (!email || typeof email !== "string" || email.length > 255) {
            return res.status(400).json({
                success: false,
                message: "A valid email address is required"
            });
        }

        const normalizedEmail = email.toLowerCase().trim();
        if (!emailRegex.test(normalizedEmail)) {
            return res.status(400).json({
                success: false,
                message: "Please provide a valid email address"
            });
        }

        if (!["admin", "user"].includes(role)) {
            return res.status(400).json({
                success: false,
                message: "Invitation role must be either 'admin' or 'user'"
            });
        }

        const existingUser = await User.findOne({ email: normalizedEmail });
        if (existingUser) {
            return res.status(409).json({
                success: false,
                message: "An account with this email already exists."
            });
        }

        const existingInvite = await Invitation.findOne({
            email: normalizedEmail,
            status: "pending",
            expiresAt: { $gt: new Date() }
        });
        if (existingInvite) {
            return res.status(409).json({
                success: false,
                message: "A pending invitation already exists for this email."
            });
        }

        const rawToken = generateInvitationToken();
        const invitation = await Invitation.create({
            email: normalizedEmail,
            role,
            tokenHash: hashInvitationToken(rawToken),
            invitedBy: req.user.id,
            invitedByEmail: req.user.email,
            expiresAt: new Date(Date.now() + INVITATION_TTL_MS),
            isDemo: Boolean(req.user.isDemo)
        });

        const invitationUrl = buildInvitationUrl(req, rawToken);

        const html = `
            <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;">
                <h2 style="color: #4f46e5; text-align: center; margin: 0 0 20px;">Administrator Invitation</h2>
                <p>Hello,</p>
                <p><strong>${escapeHtml(req.user.email)}</strong> invited you to join the SecureAuth platform as <strong>${escapeHtml(role)}</strong>.</p>
                <p style="text-align: center; margin: 28px 0;">
                    <a href="${escapeHtml(invitationUrl)}" style="display: inline-block; background: #4f46e5; color: #ffffff; text-decoration: none; padding: 12px 24px; border-radius: 8px; font-weight: bold;">Accept Invitation</a>
                </p>
                <p style="color: #64748b; font-size: 14px;">This invitation expires in 7 days. If you were not expecting it, ignore this email.</p>
                <p style="word-break: break-all; font-size: 13px; color: #4f46e5;">${escapeHtml(invitationUrl)}</p>
            </div>
        `;

        try {
            await sendEmail({
                to: normalizedEmail,
                subject: "You have been invited to SecureAuth",
                text: `Accept your invitation: ${invitationUrl}`,
                html
            });
        } catch (emailError) {
            console.error("Invitation Email Delivery Error:", emailError.code || "unknown");
            // Do not leave an invitation the recipient never received.
            invitation.status = "revoked";
            await invitation.save();

            return res.status(502).json({
                success: false,
                message: "Invitation created but the email could not be delivered. Please try again."
            });
        }

        await recordAuditEvent({
            req,
            event: "admin.invitation_created",
            actor: req.user,
            metadata: {
                invitationId: String(invitation._id),
                email: normalizedEmail,
                role
            }
        });

        const response = {
            success: true,
            message: `Invitation sent to ${normalizedEmail}.`,
            invitation: {
                id: invitation._id,
                email: invitation.email,
                role: invitation.role,
                status: invitation.status,
                expiresAt: invitation.expiresAt,
                createdAt: invitation.createdAt
            }
        };

        if (
            process.env.NODE_ENV !== "production" &&
            (!process.env.EMAIL_USER || !process.env.EMAIL_PASS)
        ) {
            response.devInviteUrl = invitationUrl;
        }

        res.status(201).json(response);

    } catch (error) {
        if (error && error.code === 11000) {
            return res.status(409).json({
                success: false,
                message: "A pending invitation already exists for this email."
            });
        }

        console.error("Admin CreateInvitation Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error creating invitation"
        });
    }
};

// 8. LIST INVITATIONS
const listInvitations = async (req, res) => {
    try {
        const scope = req.user.isDemo ? { isDemo: true } : {};
        await expireStaleInvitations(scope);

        const query = { ...scope };
        if (req.query.status && ["pending", "accepted", "revoked", "expired"].includes(req.query.status)) {
            query.status = req.query.status;
        }

        const invitations = await Invitation.find(query)
            .sort({ createdAt: -1 })
            .limit(200)
            .lean();

        res.status(200).json({
            success: true,
            count: invitations.length,
            invitations: invitations.map((invite) => ({
                id: invite._id,
                email: invite.email,
                role: invite.role,
                status: invite.status,
                invitedByEmail: invite.invitedByEmail,
                expiresAt: invite.expiresAt,
                acceptedAt: invite.acceptedAt,
                createdAt: invite.createdAt
            }))
        });
    } catch (error) {
        console.error("Admin ListInvitations Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error fetching invitations"
        });
    }
};

// 9. REVOKE AN INVITATION
const revokeInvitation = async (req, res) => {
    try {
        const { id } = req.params;

        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({
                success: false,
                message: "Invalid invitation ID"
            });
        }

        const query = { _id: id, status: "pending" };
        if (req.user.isDemo) {
            query.isDemo = true;
        }

        const invitation = await Invitation.findOneAndUpdate(
            query,
            { $set: { status: "revoked" } },
            { returnDocument: "after" }
        );

        if (!invitation) {
            return res.status(404).json({
                success: false,
                message: "Pending invitation not found."
            });
        }

        await recordAuditEvent({
            req,
            event: "admin.invitation_revoked",
            actor: req.user,
            metadata: {
                invitationId: String(invitation._id),
                email: invitation.email
            }
        });

        res.status(200).json({
            success: true,
            message: `Invitation for ${invitation.email} revoked.`
        });
    } catch (error) {
        console.error("Admin RevokeInvitation Error:", error);
        res.status(500).json({
            success: false,
            message: "Internal Server Error revoking invitation"
        });
    }
};

module.exports = {
    getStats,
    getAllUsers,
    updateUserRole,
    toggleUserStatus,
    deleteUser,
    getAuditLogs,
    createInvitation,
    listInvitations,
    revokeInvitation
};
