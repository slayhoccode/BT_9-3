const jwt = require("jsonwebtoken");
const userController = require("../controllers/users");

const SECRET = process.env.JWT_SECRET || "HUTECH";

/* =================================
   Mapping role → permission (tĩnh)
================================= */
const ROLE_PERMISSION_MAP = {
    admin: ["*"],        // full quyền
    mod: ["readall"]
};

/* =========================
   Middleware: Check Login
========================= */
const checkLogin = (req, res, next) => {
    try {
        let token = null;

        // token từ cookie
        if (req.cookies?.token) {
            token = req.cookies.token;
        }
        // token từ header
        else if (req.headers.authorization?.startsWith("Bearer ")) {
            token = req.headers.authorization.split(" ")[1];
        }

        if (!token) {
            return res.status(403).json({ message: "ban chua dang nhap" });
        }

        const decoded = jwt.verify(token, SECRET);

        req.userId = decoded.id;
        req.userRole = decoded.role; // nếu JWT có role

        next();

    } catch (err) {
        return res.status(403).json({ message: "ban chua dang nhap" });
    }
};


/* =========================
   Middleware: Check Role
========================= */
const checkRole = (...requiredRoles) => {

    const roles = requiredRoles.map(r => r.toLowerCase());

    return async (req, res, next) => {

        try {

            let role = req.userRole;

            // nếu JWT chưa có role → query DB
            if (!role) {
                const user = await userController.FindByID(req.userId);

                if (!user?.role?.name) {
                    return res.status(403).json({ message: "ban khong co quyen" });
                }

                role = user.role.name;
            }

            role = role.toLowerCase();

            if (!roles.includes(role)) {
                return res.status(403).json({ message: "ban khong co quyen" });
            }

            next();

        } catch (error) {

            return res.status(500).json({
                message: "internal server error"
            });

        }

    };

};


/* =========================
   Middleware: Check Permission
========================= */
const checkPermission = (...requiredPermissions) => {

    const required = requiredPermissions.map(p => p.toLowerCase());

    return async (req, res, next) => {

        try {

            if (!req.userId || required.length === 0) {
                return res.status(403).json({ message: "ban khong co quyen" });
            }

            const user = await userController.FindByID(req.userId);

            if (!user || !user.role) {
                return res.status(403).json({ message: "ban khong co quyen" });
            }

            let permissions = [];

            // 1. nếu role có permissions trong DB
            if (Array.isArray(user.role.permissions)) {
                permissions = user.role.permissions.map(p => p.toLowerCase());
            }

            // 2. nếu chỉ có role.name → dùng mapping tĩnh
            else if (user.role.name) {
                const roleName = user.role.name.toLowerCase();
                permissions = ROLE_PERMISSION_MAP[roleName] || [];
            }

            // full permission
            if (permissions.includes("*")) {
                return next();
            }

            const hasPermission = permissions.some(p => required.includes(p));

            if (hasPermission) {
                return next();
            }

            return res.status(403).json({ message: "ban khong co quyen" });

        } catch (error) {

            return res.status(500).json({
                message: "internal server error"
            });

        }

    };

};


module.exports = {
    checkLogin,
    checkRole,
    checkPermission
};