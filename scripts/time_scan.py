import sys, time
sys.path.insert(0, ".")
from app.ml.model_store import store
t0 = time.time()
store.load()
print("Model load seconds: %.2f" % (time.time() - t0))
from app.services.message_service import scan_message
tests = {
    "link message": "Your SBI account is blocked. Verify now: http://sbi-secure-login.xyz/verify/account.php",
    "text only": "Refund of Rs 5000 is pending. Enter your UPI PIN to receive the money.",
}
for name, msg in tests.items():
    scan_message(msg)
    n = 10
    t1 = time.time()
    for _ in range(n):
        scan_message(msg)
    print("%s: %.3f seconds per scan (average of %d)" % (name, (time.time() - t1) / n, n))
