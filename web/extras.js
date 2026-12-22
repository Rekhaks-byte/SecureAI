(function(){
  function el(tag, css, text){
    var e = document.createElement(tag);
    if(css) e.style.cssText = css;
    if(text) e.textContent = text;
    return e;
  }
  var btnCss = "background:#fff;color:#b0124a;border:0;border-radius:18px;padding:8px 14px;margin:3px;font-weight:bold;font-size:14px;cursor:pointer;text-decoration:none;display:inline-block";
  var bar = el("div", "background:#ffd6e7;border-bottom:3px solid #b0124a;padding:6px;text-align:center;position:relative;z-index:50");
  bar.id = "emergency-bar";

  var b1 = el("button", btnCss, "I was just scammed");
  b1.onclick = function(){
    var all = document.querySelectorAll("button,a,li,div,span");
    for(var i=0;i<all.length;i++){
      var t = (all[i].textContent||"").trim();
      if(t === "Help" || t === "Recovery" || t === "Help / Recovery"){ all[i].click(); window.scrollTo(0,0); return; }
    }
    alert("Call 1930 now. Then open the Help tab for your recovery plan.");
  };

  var b2 = el("a", btnCss, "Call 1930");
  b2.href = "tel:1930";

  var big = false;
  var b3 = el("button", btnCss, "Large text");
  b3.onclick = function(){
    big = !big;
    document.documentElement.style.fontSize = big ? "125%" : "";
  };

  var b4 = el("button", btnCss, "Warn family");
  b4.onclick = function(){
    var msg = "Scam alert! Do not click unknown links or share OTP, PIN or card details. Check suspicious messages with SecureAI. If scammed, call 1930 immediately.";
    window.open("https://wa.me/?text=" + encodeURIComponent(msg), "_blank");
  };

  bar.appendChild(b1); bar.appendChild(b2); bar.appendChild(b3); bar.appendChild(b4);
  document.body.insertBefore(bar, document.body.firstChild);
})();
