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
