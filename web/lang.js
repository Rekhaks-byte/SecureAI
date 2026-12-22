(function(){
var D={
"SecureAI scan result":["SecureAI स्कैन नतीजा","SecureAI ಸ್ಕ್ಯಾನ್ ಫಲಿತಾಂಶ"],"Risk":["जोखिम","ಅಪಾಯ"],"Checked":["जाँचा गया","ಪರಿಶೀಲಿಸಲಾಗಿದೆ"],
"Never share your OTP or PIN. Verify through the official app or website.":["अपना OTP या PIN किसी को न बताएँ। आधिकारिक ऐप या वेबसाइट से पुष्टि करें।","ನಿಮ್ಮ OTP ಅಥವಾ PIN ಅನ್ನು ಯಾರಿಗೂ ಹೇಳಬೇಡಿ. ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ."],

"Scan":["स्कैन","ಸ್ಕ್ಯಾನ್"],"History":["इतिहास","ಇತಿಹಾಸ"],"Learn":["सीखें","ಕಲಿಯಿರಿ"],"Help":["मदद","ಸಹಾಯ"],
"Dark":["गहरा","ಗಾಢ"],"Light":["हल्का","ಹಗುರ"],
"Check links, messages, QR codes and Android apps for scam risk":["लिंक, संदेश, QR कोड और Android ऐप में ठगी का खतरा जाँचें","ಲಿಂಕ್, ಸಂದೇಶ, QR ಕೋಡ್ ಮತ್ತು Android ಆ್ಯಪ್‌ಗಳಲ್ಲಿ ವಂಚನೆಯ ಅಪಾಯವನ್ನು ಪರಿಶೀಲಿಸಿ"],
"Paste":["चिपकाएँ","ಅಂಟಿಸಿ"],"Get verdict":["नतीजा देखें","ಫಲಿತಾಂಶ ನೋಡಿ"],"Start again":["फिर से शुरू करें","ಮತ್ತೆ ಪ್ರಾರಂಭಿಸಿ"],
"Paste a link here":["यहाँ लिंक चिपकाएँ","ಇಲ್ಲಿ ಲಿಂಕ್ ಅಂಟಿಸಿ"],
"Or upload a QR picture:":["या QR की तस्वीर अपलोड करें:","ಅಥವಾ QR ಚಿತ್ರವನ್ನು ಅಪ್‌ಲೋಡ್ ಮಾಡಿ:"],
"What does the risk score mean?":["जोखिम स्कोर का क्या मतलब है?","ಅಪಾಯದ ಸ್ಕೋರ್‌ನ ಅರ್ಥವೇನು?"],
"- we found no warning signs. Still stay careful with unknown senders.":["- हमें कोई चेतावनी संकेत नहीं मिला। फिर भी अनजान लोगों से सावधान रहें।","- ಯಾವುದೇ ಎಚ್ಚರಿಕೆಯ ಸೂಚನೆ ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ ಅಪರಿಚಿತರ ಬಗ್ಗೆ ಜಾಗರೂಕರಾಗಿರಿ."],
"- some warning signs. Do not click, pay or share details until you verify through the official website or app.":["- कुछ चेतावनी संकेत हैं। आधिकारिक वेबसाइट या ऐप से पुष्टि करने तक क्लिक न करें, भुगतान न करें और जानकारी साझा न करें।","- ಕೆಲವು ಎಚ್ಚರಿಕೆಯ ಸೂಚನೆಗಳಿವೆ. ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್ ಅಥವಾ ಆ್ಯಪ್ ಮೂಲಕ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳುವವರೆಗೆ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ಹಣ ಪಾವತಿಸಬೇಡಿ, ವಿವರಗಳನ್ನು ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."],
"- several warning signs match known scam patterns. Do not open it or enter any details.":["- कई चेतावनी संकेत ज्ञात ठगी के तरीकों से मेल खाते हैं। इसे न खोलें और कोई जानकारी न भरें।","- ಹಲವು ಎಚ್ಚರಿಕೆಯ ಸೂಚನೆಗಳು ತಿಳಿದ ವಂಚನೆಯ ಮಾದರಿಗಳಿಗೆ ಹೊಂದುತ್ತವೆ. ಇದನ್ನು ತೆರೆಯಬೇಡಿ, ಯಾವುದೇ ವಿವರ ನಮೂದಿಸಬೇಡಿ."],
"- strong, repeated signs of a scam or malicious app. Do not interact with it, and report it.":["- ठगी या हानिकारक ऐप के मजबूत और बार-बार दिखने वाले संकेत। इससे संपर्क न करें और इसकी शिकायत करें।","- ವಂಚನೆ ಅಥವಾ ಹಾನಿಕಾರಕ ಆ್ಯಪ್‌ನ ಬಲವಾದ ಮತ್ತು ಪುನರಾವರ್ತಿತ ಸೂಚನೆಗಳು. ಅದರೊಂದಿಗೆ ಸಂವಹನ ಮಾಡಬೇಡಿ ಮತ್ತು ವರದಿ ಮಾಡಿ."],
"The score is a guide, not a guarantee. APK checks use fixed rules, not a malware-detection model.":["स्कोर केवल एक मार्गदर्शन है, गारंटी नहीं। APK जाँच तय नियमों पर चलती है, मैलवेयर पहचानने वाले मॉडल पर नहीं।","ಸ್ಕೋರ್ ಒಂದು ಮಾರ್ಗದರ್ಶಿ ಮಾತ್ರ, ಖಾತರಿಯಲ್ಲ. APK ಪರಿಶೀಲನೆ ನಿಗದಿತ ನಿಯಮಗಳನ್ನು ಬಳಸುತ್ತದೆ, ಮಾಲ್‌ವೇರ್ ಪತ್ತೆ ಮಾದರಿಯನ್ನಲ್ಲ."],
"Demo apps":["डेमो ऐप","ಡೆಮೊ ಆ್ಯಪ್‌ಗಳು"],
"(safe generated test files, not real malware)":["(सुरक्षित टेस्ट फ़ाइलें, असली मैलवेयर नहीं)","(ಸುರಕ್ಷಿತ ಪರೀಕ್ಷಾ ಫೈಲ್‌ಗಳು, ನಿಜವಾದ ಮಾಲ್‌ವೇರ್ ಅಲ್ಲ)"],
"Upload an .apk":["APK फ़ाइल अपलोड करें","APK ಫೈಲ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ"],"Analyse APK":["APK जाँचें","APK ಪರಿಶೀಲಿಸಿ"],
"Export history":["इतिहास निर्यात करें","ಇತಿಹಾಸ ರಫ್ತು ಮಾಡಿ"],"Clear history":["इतिहास मिटाएँ","ಇತಿಹಾಸ ಅಳಿಸಿ"],
"Common scams in India":["भारत में आम ठगी","ಭಾರತದಲ್ಲಿ ಸಾಮಾನ್ಯ ವಂಚನೆಗಳು"],
"Tap a scam to see how to spot it.":["ठगी पहचानने का तरीका देखने के लिए उस पर टैप करें।","ವಂಚನೆಯನ್ನು ಗುರುತಿಸುವ ವಿಧಾನ ನೋಡಲು ಅದರ ಮೇಲೆ ಟ್ಯಾಪ್ ಮಾಡಿ."],
"Recovery plan: help for a scam that already happened":["रिकवरी प्लान: ठगी हो चुकी हो तो मदद","ರಿಕವರಿ ಯೋಜನೆ: ವಂಚನೆ ಈಗಾಗಲೇ ನಡೆದಿದ್ದರೆ ಸಹಾಯ"],
"Do not type your OTP, PIN, CVV or full card number here. Nothing you type is sent anywhere or saved.":["यहाँ अपना OTP, PIN, CVV या पूरा कार्ड नंबर न लिखें। आप जो लिखते हैं वह कहीं भेजा या सहेजा नहीं जाता।","ಇಲ್ಲಿ ನಿಮ್ಮ OTP, PIN, CVV ಅಥವಾ ಪೂರ್ಣ ಕಾರ್ಡ್ ಸಂಖ್ಯೆಯನ್ನು ಬರೆಯಬೇಡಿ. ನೀವು ಬರೆಯುವುದು ಎಲ್ಲಿಯೂ ಕಳುಹಿಸಲ್ಪಡುವುದಿಲ್ಲ ಅಥವಾ ಉಳಿಸಲ್ಪಡುವುದಿಲ್ಲ."],
"1. What happened? Tick all that apply.":["1. क्या हुआ? जो लागू हो सब चुनें।","1. ಏನಾಯಿತು? ಅನ್ವಯಿಸುವ ಎಲ್ಲವನ್ನೂ ಗುರುತಿಸಿ."],
"I sent money (UPI, card, net banking or cash)":["मैंने पैसे भेजे (UPI, कार्ड, नेट बैंकिंग या नकद)","ನಾನು ಹಣ ಕಳುಹಿಸಿದೆ (UPI, ಕಾರ್ಡ್, ನೆಟ್ ಬ್ಯಾಂಕಿಂಗ್ ಅಥವಾ ನಗದು)"],
"I shared an OTP, PIN, CVV or password":["मैंने OTP, PIN, CVV या पासवर्ड बता दिया","ನಾನು OTP, PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಂಡೆ"],
"I clicked a link or opened a page and typed details":["मैंने लिंक खोला या पेज पर जानकारी भर दी","ನಾನು ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿದೆ ಅಥವಾ ಪುಟದಲ್ಲಿ ವಿವರ ನಮೂದಿಸಿದೆ"],
"I installed an app or APK":["मैंने कोई ऐप या APK इंस्टॉल किया","ನಾನು ಆ್ಯಪ್ ಅಥವಾ APK ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿದೆ"],
"I shared Aadhaar, PAN or other ID documents":["मैंने आधार, पैन या अन्य पहचान दस्तावेज़ साझा किए","ನಾನು ಆಧಾರ್, ಪ್ಯಾನ್ ಅಥವಾ ಇತರ ಗುರುತಿನ ದಾಖಲೆಗಳನ್ನು ಹಂಚಿಕೊಂಡೆ"],
"My WhatsApp, email or social media account was taken over":["मेरा WhatsApp, ईमेल या सोशल मीडिया अकाउंट हैक हो गया","ನನ್ನ WhatsApp, ಇಮೇಲ್ ಅಥವಾ ಸಾಮಾಜಿಕ ಮಾಧ್ಯಮ ಖಾತೆಯನ್ನು ಕಬಳಿಸಲಾಗಿದೆ"],
"2. When did it happen? (leave empty if unsure)":["2. यह कब हुआ? (पक्का न हो तो खाली छोड़ें)","2. ಇದು ಯಾವಾಗ ನಡೆಯಿತು? (ಖಚಿತವಿಲ್ಲದಿದ್ದರೆ ಖಾಲಿ ಬಿಡಿ)"],
"3. Amount lost in rupees (if any)":["3. गँवाई गई रकम रुपयों में (यदि कोई)","3. ಕಳೆದುಕೊಂಡ ಮೊತ್ತ ರೂಪಾಯಿಗಳಲ್ಲಿ (ಇದ್ದರೆ)"],
"for example 5000":["जैसे 5000","ಉದಾಹರಣೆ 5000"],
"4. How did you pay?":["4. आपने भुगतान कैसे किया?","4. ನೀವು ಹೇಗೆ ಪಾವತಿಸಿದಿರಿ?"],
"5. Your bank":["5. आपका बैंक","5. ನಿಮ್ಮ ಬ್ಯಾಂಕ್"],"bank name":["बैंक का नाम","ಬ್ಯಾಂಕ್ ಹೆಸರು"],
"6. Last 4 digits of your account or card":["6. खाते या कार्ड के आखिरी 4 अंक","6. ಖಾತೆ ಅಥವಾ ಕಾರ್ಡ್‌ನ ಕೊನೆಯ 4 ಅಂಕೆಗಳು"],
"last 4 digits only":["सिर्फ आखिरी 4 अंक","ಕೊನೆಯ 4 ಅಂಕೆಗಳು ಮಾತ್ರ"],
"7. Transaction ID or UTR (from your bank SMS or UPI app)":["7. ट्रांज़ैक्शन ID या UTR (बैंक SMS या UPI ऐप से)","7. ಟ್ರಾನ್ಸಾಕ್ಷನ್ ID ಅಥವಾ UTR (ಬ್ಯಾಂಕ್ SMS ಅಥವಾ UPI ಆ್ಯಪ್‌ನಿಂದ)"],
"8. The scammer's phone number, UPI ID, account or link":["8. ठग का फ़ोन नंबर, UPI ID, खाता या लिंक","8. ವಂಚಕನ ಫೋನ್ ಸಂಖ್ಯೆ, UPI ID, ಖಾತೆ ಅಥವಾ ಲಿಂಕ್"],
"9. What happened, in a sentence or two (optional)":["9. क्या हुआ, एक-दो वाक्यों में (वैकल्पिक)","9. ಏನಾಯಿತು, ಒಂದು ಅಥವಾ ಎರಡು ವಾಕ್ಯಗಳಲ್ಲಿ (ಐಚ್ಛಿಕ)"],
"Make my recovery plan":["मेरा रिकवरी प्लान बनाएँ","ನನ್ನ ರಿಕವರಿ ಯೋಜನೆ ರಚಿಸಿ"],
"Start over":["फिर से शुरू करें","ಮತ್ತೆ ಪ್ರಾರಂಭಿಸಿ"],
"Do this now":["अभी यह करें","ಈಗಲೇ ಇದನ್ನು ಮಾಡಿ"],
"Your action plan":["आपकी कार्य योजना","ನಿಮ್ಮ ಕ್ರಿಯಾ ಯೋಜನೆ"],
"Script for 1930":["1930 के लिए स्क्रिप्ट","1930 ಗಾಗಿ ಸ್ಕ್ರಿಪ್ಟ್"],
"Letter to your bank":["आपके बैंक को पत्र","ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ಗೆ ಪತ್ರ"],
"Fill the [brackets], then copy. You can edit the text.":["[ब्रैकेट] भरें, फिर कॉपी करें। आप पाठ बदल सकते हैं।","[ಬ್ರಾಕೆಟ್‌ಗಳನ್ನು] ತುಂಬಿ, ನಂತರ ನಕಲಿಸಿ. ನೀವು ಪಠ್ಯವನ್ನು ಬದಲಾಯಿಸಬಹುದು."],
"Copy":["कॉपी करें","ನಕಲಿಸಿ"],"Download my plan":["मेरा प्लान डाउनलोड करें","ನನ್ನ ಯೋಜನೆ ಡೌನ್‌ಲೋಡ್ ಮಾಡಿ"],
"Get my recovery plan":["मेरा रिकवरी प्लान पाएँ","ನನ್ನ ರಿಕವರಿ ಯೋಜನೆ ಪಡೆಯಿರಿ"],
"Tick at least one thing that happened.":["कम से कम एक बात चुनें जो हुई।","ನಡೆದ ಕನಿಷ್ಠ ಒಂದು ವಿಷಯವನ್ನು ಗುರುತಿಸಿ."],
"Quick steps for each situation":["हर स्थिति के लिए त्वरित कदम","ಪ್ರತಿ ಸನ್ನಿವೇಶಕ್ಕೆ ತ್ವರಿತ ಹಂತಗಳು"],
"Is it a scam? 5 quick questions":["क्या यह ठगी है? 5 त्वरित सवाल","ಇದು ವಂಚನೆಯೇ? 5 ಸಣ್ಣ ಪ್ರಶ್ನೆಗಳು"],
"For calls, WhatsApp messages and offers the scanner cannot read. This is a rule-based checklist, not the AI model.":["कॉल, WhatsApp संदेश और ऑफ़र के लिए जिन्हें स्कैनर नहीं पढ़ सकता। यह नियमों पर आधारित चेकलिस्ट है, AI मॉडल नहीं।","ಸ್ಕ್ಯಾನರ್ ಓದಲಾಗದ ಕರೆಗಳು, WhatsApp ಸಂದೇಶಗಳು ಮತ್ತು ಆಫರ್‌ಗಳಿಗೆ. ಇದು ನಿಯಮ ಆಧಾರಿತ ಪರಿಶೀಲನಾ ಪಟ್ಟಿ, AI ಮಾದರಿ ಅಲ್ಲ."],
"Why:":["क्यों:","ಏಕೆ:"],
"Wording: credentials":["शब्द: लॉगिन या पासवर्ड जैसी जानकारी माँगना","ಪದಗಳು: ಲಾಗಿನ್ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಮಾಹಿತಿ ಕೇಳುವುದು"],
"Wording: money, loan or reward lure":["शब्द: पैसे, लोन या इनाम का लालच","ಪದಗಳು: ಹಣ, ಸಾಲ ಅಥವಾ ಬಹುಮಾನದ ಆಮಿಷ"],
"Wording: asks for your UPI PIN or a request approval to receive money":["शब्द: पैसे पाने के लिए आपका UPI PIN या रिक्वेस्ट की मंज़ूरी माँगना","ಪದಗಳು: ಹಣ ಪಡೆಯಲು ನಿಮ್ಮ UPI PIN ಅಥವಾ ವಿನಂತಿ ಅನುಮೋದನೆ ಕೇಳುವುದು"],
"SAFE":["सुरक्षित","ಸುರಕ್ಷಿತ"],
"SUSPICIOUS":["संदिग्ध","ಅನುಮಾನಾಸ್ಪದ"],
"DANGEROUS":["खतरनाक","ಅಪಾಯಕಾರಿ"],
"SECUREAI SCAN REPORT":["SECUREAI स्कैन रिपोर्ट","SECUREAI ಸ್ಕ್ಯಾನ್ ವರದಿ"],
"Made on":["बनाया गया","ತಯಾರಿಸಿದ ದಿನಾಂಕ"],
"To report a scam: call 1930 or visit cybercrime.gov.in":["ठगी की रिपोर्ट करने के लिए 1930 पर कॉल करें या cybercrime.gov.in पर जाएँ","ವಂಚನೆಯನ್ನು ವರದಿ ಮಾಡಲು 1930 ಗೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ಗೆ ಭೇಟಿ ನೀಡಿ"],
"No suspicious wording or links found":["कोई संदिग्ध शब्द या लिंक नहीं मिला","ಯಾವುದೇ ಅನುಮಾನಾಸ್ಪದ ಪದಗಳು ಅಥವಾ ಲಿಂಕ್‌ಗಳು ಕಂಡುಬಂದಿಲ್ಲ"],
};
var IDX={hi:0,kn:1},NAME={en:"English",hi:"हिन्दी",kn:"ಕನ್ನಡ"},R={hi:{},kn:{}};
for(var k in D){R.hi[D[k][0]]=k;R.kn[D[k][1]]=k}
var lang="en";try{lang=localStorage.getItem("secureai-lang")||"en"}catch(e){}
function eng(s){if(D[s])return s;if(R.hi[s])return R.hi[s];if(R.kn[s])return R.kn[s];return null}
function conv(s){var k=s.trim();if(!k)return s;var e=eng(k);if(!e)return s;var t=lang==="en"?e:D[e][IDX[lang]];return s.replace(k,t)}
function apply(){
 var w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT,null),n,ch=[];
 while(n=w.nextNode()){var p=n.parentNode&&n.parentNode.nodeName;if(p==="SCRIPT"||p==="STYLE"||p==="TEXTAREA")continue;var v=conv(n.nodeValue);if(v!==n.nodeValue)ch.push([n,v])}
 ch.forEach(function(c){c[0].nodeValue=c[1]});
 document.querySelectorAll("[placeholder]").forEach(function(e){var a=e.getAttribute("placeholder"),v=conv(a);if(v!==a)e.setAttribute("placeholder",v)});
 document.documentElement.lang=lang}
var sel=document.createElement("select");sel.id="langsel";sel.setAttribute("aria-label","Language");sel.style.cssText="width:auto;padding:6px;margin-right:8px";
["en","hi","kn"].forEach(function(c){var o=document.createElement("option");o.value=c;o.textContent=NAME[c];sel.appendChild(o)});
sel.value=lang;
sel.onchange=function(){lang=sel.value;try{localStorage.setItem("secureai-lang",lang)}catch(e){}apply()};
var th=document.getElementById("theme");if(th&&th.parentNode)th.parentNode.insertBefore(sel,th);
var timer=null;
new MutationObserver(function(){clearTimeout(timer);timer=setTimeout(apply,30)}).observe(document.body,{childList:true,subtree:true,characterData:true});
apply();
window.secureaiTr=function(t){return String(t).split(/\r?\n/).map(function(l){var m=l.match(/^(\s*-\s*)?(.*)$/);var core=m[2];var e=eng(core.trim());if(!e)return l;var o=lang==='en'?e:D[e][IDX[lang]];return (m[1]||'')+o}).join('\r\n')};
})();
