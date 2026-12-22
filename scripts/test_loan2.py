import sys
sys.path.insert(0, ".")
from app.services.message_service import scan_message
link = "www." + "fastloan-india" + ".xyz"
for m in ["Pre-approved instant loan, no documents. Apply today only: " + link,
          "Pre-approved instant loan, no documents. Apply today only: http://" + link[4:] + "/apply"]:
    r = scan_message(m)
    print(r["risk_level"], r["risk_score"], "| text_score", r["metadata"]["text_score"], "| links", r["metadata"]["links_found"], "| link_scores", r["metadata"]["link_scores"])
