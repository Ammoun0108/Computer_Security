require("dotenv").config();
const express = require("express");
const cors = require('cors');
const app = express();
const PORT = 3000;
const rateLimiter = require("./middleware/rateLimiter");
const authRoutes = require("./routes/authRoutes");
const vehicleRoutes = require("./routes/vehicleRoutes");

app.use(cors());
app.use(express.json());
app.use("/api/",rateLimiter);
app.use("/api",authRoutes);
app.use("/api",vehicleRoutes);

app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});