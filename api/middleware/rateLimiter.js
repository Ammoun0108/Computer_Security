const rateLimit = require("express-rate-limit");
const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 30,
    message: {
        error: "Too many requests"
    }
})
module.exports = apiLimiter;