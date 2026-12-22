"""Permission knowledge base: short name -> (category, severity 0-3, plain description)."""
PERMS = {
    "READ_SMS": ("sms", 3, "Can read your text messages, including OTPs."),
    "RECEIVE_SMS": ("sms", 3, "Can intercept incoming text messages."),
    "SEND_SMS": ("sms", 3, "Can send text messages (possible premium-rate abuse)."),
    "READ_CONTACTS": ("contacts", 2, "Can read your contacts."),
    "WRITE_CONTACTS": ("contacts", 2, "Can modify your contacts."),
    "READ_CALL_LOG": ("call_log", 3, "Can read your call history."),
    "CALL_PHONE": ("phone", 2, "Can place calls without asking."),
    "RECORD_AUDIO": ("microphone", 2, "Can record audio."),
    "CAMERA": ("camera", 2, "Can use the camera."),
    "ACCESS_FINE_LOCATION": ("location", 2, "Can get your precise location."),
    "ACCESS_COARSE_LOCATION": ("location", 1, "Can get your approximate location."),
    "READ_PHONE_STATE": ("phone", 1, "Can read phone identity and status."),
    "SYSTEM_ALERT_WINDOW": ("overlay", 2, "Can draw over other apps (used for fake login screens)."),
    "REQUEST_INSTALL_PACKAGES": ("install", 2, "Can ask to install other apps."),
    "BIND_ACCESSIBILITY_SERVICE": ("accessibility", 3, "Can read the screen and perform taps."),
    "BIND_DEVICE_ADMIN": ("device_admin", 3, "Can act as device administrator."),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("notifications", 2, "Can read all notifications."),
    "RECEIVE_BOOT_COMPLETED": ("persistence", 1, "Starts automatically when the phone boots."),
    "MANAGE_EXTERNAL_STORAGE": ("storage", 2, "Can access all files on the device."),
    "READ_EXTERNAL_STORAGE": ("storage", 1, "Can read shared storage."),
    "WRITE_EXTERNAL_STORAGE": ("storage", 1, "Can write shared storage."),
    "QUERY_ALL_PACKAGES": ("inventory", 1, "Can list every installed app."),
    "DISABLE_KEYGUARD": ("keyguard", 2, "Can disable the lock screen."),
    "INTERNET": ("network", 0, "Can use the internet."),
    "ACCESS_NETWORK_STATE": ("network", 0, "Can check network status."),
    "VIBRATE": ("misc", 0, "Can vibrate the phone."),
    "WAKE_LOCK": ("misc", 0, "Can keep the phone awake."),
}
SENSITIVE_CATS = {"sms", "contacts", "call_log", "location", "microphone", "camera"}


def short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def describe(name: str) -> dict:
    s = short(name)
    cat, sev, desc = PERMS.get(s, ("other", 0, "Not in the knowledge base."))
    return {"name": s, "category": cat, "severity": sev, "description": desc}
