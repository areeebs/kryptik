/* Run: node extension/tests/payload-redos.test.js. Hostile inputs built to make a regular expression backtrack. Each must finish well under a second,
   because this runs inside the popup and the site. (A first version of the SQL injection rule hung on the comment storm case.) */
require("../lib/payload.js");const P=globalThis.KPayload;
// Time the whole analyzer on hostile strings that try to make regexes backtrack. Each must finish fast.
const N=50000, cases={
 "comment storm":"union"+("/*"+"x".repeat(10)+"*/").repeat(8000)+"select",
 "spaces after union":"union"+" ".repeat(N)+"x","spaces before select":" ".repeat(N)+"select",
 "powershell then spaces":"powershell"+" ".repeat(N),"powershell -e long":"powershell -e "+"A".repeat(N)+"!",
 "iex then junk":"iex"+"x".repeat(N),"iex then lines":("iex\n").repeat(N/4),"downloadstring many":"downloadstring ".repeat(N/15),
 "dollar brace":"${".repeat(N/2),"{{ many":"{{".repeat(N/2),"quotes":"' or ".repeat(N/5),"unclosed tag":"<script ".repeat(N/8),"lt many":"<".repeat(N),
 "backslash x":"\\x41".repeat(N/4),"dots slash":"../".repeat(N/3),"percent":"%2e".repeat(N/3),"base64 long":"QUJD".repeat(N/4),"b64 almost":"QUJD".repeat(N/4)+"=",
 "semicolons":";".repeat(N),"pipes":"curl x |".repeat(N/8),"curl then spaces":"curl "+" ".repeat(N),"bash -i":"bash -i "+" ".repeat(N),
 "socket":"socket.socket("+"(".repeat(N/2),"mkfifo":"mkfifo "+"a".repeat(N),"wmic":"wmic "+"x".repeat(N),"certutil":"certutil"+" -x".repeat(N/3),
 "schtasks":"schtasks"+"x".repeat(N),"reg add":"reg add "+"\\".repeat(N),"msbuild":"msbuild "+"x ".repeat(N/2),"installutil":"installutil "+"-x ".repeat(N/3),
 "caret":"a^".repeat(N/2),"backtick words":"a`b`".repeat(N/4),"plus quotes":"'+'".repeat(N/3),"unicode":"é".repeat(N),"crlf":"\r\n".repeat(N/2),"digits ip":"1.".repeat(N/2)
};
let worst=0,slow=[];for(const [k,v] of Object.entries(cases)){const t=process.hrtime.bigint();P.analyze(v);const ms=Number(process.hrtime.bigint()-t)/1e6;worst=Math.max(worst,ms);console.log(k.padEnd(24),ms.toFixed(0).padStart(6),"ms");if(ms>1000)slow.push(k)}
console.log("worst",worst.toFixed(0),"ms; slow(>1s):",slow.join(", ")||"none");
require("assert").ok(worst < 1000, "slow inputs: " + slow.join(", "));
