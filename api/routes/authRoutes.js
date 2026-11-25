const express = require("express");
const router = express.Router();
const jwt = require("jsonwebtoken");
const SECRET = process.env.JWT_SECRET;
const users = require("../data/user");
if (!SECRET) {
    throw new Error("JWT_SECRET is not defined in the environment variables");
}

router.post("/login", (req, res) => {
    console.log("Request body:", req.body);
    const { username, password } = req.body ?? {};
    if (!username || !password) {
        return res.status(400).json({ message: "Username and password required" });
    }
    const user = users.find(u => u.username === username && u.password === password);
    if (!user) {
        return res.status(401).json({ message: "Invalid username or password" });
    }
    const token = jwt.sign({ userId: user.id }, SECRET, { expiresIn: '1h' });
    res.json({ message: "Login successful",
        token
     });
});
module.exports = router;