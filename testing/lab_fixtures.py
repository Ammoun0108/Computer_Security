# LAB FIXTURES ONLY — NOT FOR PRODUCTION
"""Centralized lab demo accounts, vehicle ownership, and SMS phone numbers."""

LAB_USERS: dict[str, str] = {
    "alaina": "alaina-pass",
    "chris": "chris-pass",
}

LAB_OWNERS: dict[str, str] = {
    "veh01": "alaina",
    "veh02": "chris",
}

LAB_TRUSTED_SMS: dict[str, str] = {
    "veh01": "+15550001111",
    "veh02": "+15550002222",
}

# Simulated GPS position of each lab vehicle (no real location data).
LAB_LOCATIONS: dict[str, tuple[float, float]] = {
    "veh01": (42.4148, -83.1380),
    "veh02": (42.3314, -83.0458),
}
