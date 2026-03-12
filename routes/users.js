var express = require("express");
var router = express.Router();
let bcrypt = require('bcrypt')
let { userPostValidation, validateResult } =
  require('../utils/validationHandler')
let { checkLogin,checkRole } = require('../utils/authHandler')

let userController = require("../controllers/users");
let AuditModel = require('../schemas/audits');


router.get("/", checkLogin,checkRole("ADMIN") , async function (req, res) {
  let result = await userController.getAllUser();
  res.send(result)
});

router.get("/:id", checkLogin,checkRole("ADMIN","MODERATOR"), async function (req, res) {
  try {
    let result = await userController.FindByID(req.params.id)
    if (result) {
      res.send(result);
    }
    else {
      res.status(404).send({ message: "id not found" });
    }
  } catch (error) {
    res.status(404).send({ message: "id not found" });
  }
});

router.post("/", userPostValidation, validateResult,
  async function (req, res) {
    try {
      let newItem = await userController.CreateAnUser(
        req.body.username,
        req.body.password,
        req.body.email,
        req.body.role,
        "", "",
        false
      )
      // populate cho đẹp
      let saved = await userController.FindByID(newItem._id);
      res.send(saved);
    } catch (err) {
      res.status(400).send({ message: err.message });
    }
  });

router.put("/:id", async function (req, res) {
  try {
    let id = req.params.id;
    let updatedItem = await userModel.findOne({ _id: id, isDeleted: false })
    if (!updatedItem) return res.status(404).send({ message: "id not found" });
    let keys = Object.keys(req.body);
    for (const key of keys) {
      updatedItem[key] = req.body[key];
    }
    await updatedItem.save();
    let populated = await userModel
      .findById(updatedItem._id)
    res.send(populated);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});
router.delete("/:id", async function (req, res) {
  try {
    let id = req.params.id;
    let updatedItem = await userModel.findByIdAndUpdate(
      id,
      { isDeleted: true },
      { new: true }
    );
    if (!updatedItem) {
      return res.status(404).send({ message: "id not found" });
    }
    res.send(updatedItem);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});
router.post("/change-password", checkLogin, async function (req, res) {
  try {
    // Expect oldpassword and newpassword in body
    const { oldpassword, newpassword } = req.body || {};

    // basic presence check
    if (!oldpassword || !newpassword) {
      return res.status(422).json({ success: false, message: "Thiếu tham số", code: 422 });
    }

    // fetch current user INCLUDING password for verification
    const userWithPass = await userController.FindByIDWithPassword(req.userId);
    if (!userWithPass) return res.status(401).json({ success: false, message: "Người dùng không tồn tại", code: 401 });

    // compare old password with stored hash
    const match = await bcrypt.compare(oldpassword, userWithPass.password);
    if (!match) {
      return res.status(401).json({ success: false, message: "Mật khẩu hiện tại không đúng", code: 401 });
    }

    // NOTE: password policy removed by request — accept any newpassword value (presence already checked)

    // update password (hash here and save)
    const salt = await bcrypt.genSalt(10);
    userWithPass.password = await bcrypt.hash(newpassword, salt);
    await userWithPass.save();

    // create audit entry (do NOT store passwords)
    const audit = new AuditModel({
      user: userWithPass._id,
      action: 'change_password',
      meta: {
        ip: req.ip || req.connection?.remoteAddress || null,
        userAgent: req.get('User-Agent') || null
      }
    });
    await audit.save();

    return res.status(200).json({ success: true, message: "Đổi mật khẩu thành công", code: 200, auditId: audit._id });

  } catch (err) {
    console.error('change-password error:', err && err.message);
    return res.status(500).json({ success: false, message: "internal server error", code: 500 });
  }
});

module.exports = router;