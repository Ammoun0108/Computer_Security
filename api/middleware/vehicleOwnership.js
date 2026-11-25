const vehicles = require("../data/vehicles");
function verifyVehicleOwnership(req, res, next) {
    const vehicleId = Number(req.params.vehicleId);
    const vehicle = vehicles.find(v => v.id === vehicleId);
    if (!vehicle) {
        return res.status(404).json({ message: "Vehicle not found" });
    }
    if (vehicle.ownerId !== req.user.userId) {
        return res.status(403).json({ message: "Forbidden" });
    }
    req.vehicle = vehicle;
    next();
}
module.exports = verifyVehicleOwnership;