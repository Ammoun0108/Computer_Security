const express = require("express");
const router = express.Router();

const authenticateToken = require("../middleware/auth");
const verifyVehicleOwnership =
    require("../middleware/vehicleOwnership");

const vehicles = require("../data/vehicles");

router.get("/vehicles", authenticateToken, (req, res) => {
    res.json(vehicles.filter(v => v.ownerId === req.user.userId))
})

router.post("/vehicles/:vehicleId/command", authenticateToken,verifyVehicleOwnership, (req, res) => {
    const {action} = req.body;
    if (!["lock", "unlock"].includes(action)) {
        return res.status(400).json({ message: "Invalid action" });
    }
    // TCU NEEDED
    res.json({ success: true, message: "Command forwarded"})
})

router.get("/vehicles/:vehicleId/status", authenticateToken, verifyVehicleOwnership, (req, res) => {
    res.json({vehicleId: req.vehicle.id, doorLocked: req.vehicle.doorLocked});
});
module.exports = router;