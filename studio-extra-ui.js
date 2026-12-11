"use strict";
(()=>{const x=BaTritExtra,r=BilaRegistry,b=BaTritCore;let data=null;
for(const [id,,name] of a.specs){const o=document.createElement("option");o.value=id;o.textContent=name;$("extProfile").append(o)}$("extProfile").value="b64";
function invalidate(){data=null;$("extText").value=$("extHex").value="";$("extUse").disabled=$("extSave").disabled=true;$("extStatus").textContent=""}
$("extInput").oninput=invalidate;$("extProfile").onchange=invalidate;
$("extDecode").onclick=()=>{invalidate();try{data=x.external($("extProfile").value,$("extInput").value);$("extHex").value=a.encode("b16",data);try{$("extText").value=a.encode("utf8",data)}catch{$("extText").value="[Không phải UTF-8 hợp lệ; dùng HEX hoặc tải byte]"}$("extStatus").textContent="PASS · "+data.length+" byte · "+a.encode("trit",data).length+" trit";$("extUse").disabled=$("extSave").disabled=false}catch(e){$("extStatus").textContent=e.message}};
$("extDetect").onclick=()=>{invalidate();const c=x.candidates($("extInput").value);$("extStatus").textContent=c.length?c.map(v=>v.name+" · "+v.bytes+" byte · HEX "+v.hex.slice(0,80)).join("\n")+"\nChọn profile nguồn rồi Giải mã.":"Không có profile mã hóa phù hợp."};
$("extUse").onclick=()=>{if(data){$("profile").value="b16";$("source").value=a.encode("b16",data);convert()}};$("extSave").onclick=()=>{if(data)save(data,"decoded.bin","application/octet-stream")};
const all=[];for(const [k,v] of Object.entries(r.keywords))all.push(["Keyword",k,v,"",x.tokenTrit(v)]);for(const [k,v] of Object.entries(r.objects))all.push(["Object/API",k,v,"",x.tokenTrit(v)]);for(const v of r.evm)all.push(["EVM source",v.id+" / "+v.semantic,v.primary,"",x.tokenTrit(v.primary)]);for(const v of r.irOps)all.push(["BilaIR",v,"—","",x.tokenTrit(v)]);for(let i=0;i<256;i++){const h=i.toString(16).padStart(2,"0");let n=r.ops[h];if(i>=96&&i<=127)n="PUSH"+(i-95);if(i>=128&&i<=143)n="DUP"+(i-127);if(i>=144&&i<=159)n="SWAP"+(i-143);if(n)all.push(["EVM opcode",n,n,h.toUpperCase(),b.bytes(Uint8Array.of(i))])}for(const [n,i] of Object.entries(b.OPS))all.push(["BAT-VM",String(i),n,"—",b.digit(i)]);
function render(){const q=$("regFilter").value.toLowerCase();$("regRows").replaceChildren();for(const row of all.filter(v=>v.join(" ").toLowerCase().includes(q))){const tr=document.createElement("tr");row.forEach((s,i)=>{const td=cell(tr,s);if(i===4)td.style.overflowWrap="anywhere"});$("regRows").append(tr)}}$("regFilter").oninput=render;render();
$("opRun").onclick=()=>{try{const id=$("opProfile").value,s=$("opInput").value,rows=id==="vm"?x.vmDisassemble(s.replace(/−/g,"-")):x.disassemble(x.external(id,s));$("opOut").textContent=JSON.stringify(rows,null,2)}catch(e){$("opOut").textContent=e.message}};
const vi=globalThis.BaTritVietnamese;
if(vi){
 $("oracleState").textContent="PASS · CVNSS4.0 "+vi.VERSION+" · SHA-256 (SRI) · "+vi.tests+"/23 self-tests";
 $("viRun").disabled=$("viPack").disabled=$("viUnpack").disabled=false;
 let lastResult=null;
 const invalidateResult=()=>{lastResult=null;$("viExport").disabled=$("viCopy").disabled=true;};
 const act=fn=>{invalidateResult();try{const text=$("viInput").value;if(text.length>49152)throw Error("Đầu vào quá dài");$("viOut").textContent=fn(text)}catch(e){$("viOut").textContent=e.message}};
 $("viInput").addEventListener("input",()=>{invalidateResult();$("viOut").textContent=""});
 $("viMode").addEventListener("change",()=>{invalidateResult();$("viOut").textContent=""});
 $("viExport").onclick=()=>{if(lastResult!==null)save(lastResult+"\n","batrit-cvnss.json","application/json;charset=utf-8")};
 $("viCopy").onclick=()=>{if(lastResult!==null)copy(lastResult)};
 $("viRun").onclick=()=>act(text=>{let mode=$("viMode").value;if(["compact","trit","bilatrit","b16","b64"].includes(mode))text=a.encode("utf8",x.external(mode==="compact"?"cvss":mode,text));else if(text.length>4096)throw Error("Giới hạn 4096 ký tự");const v=vi.convert(mode==="cqn"?"cqn":"cvss",text);lastResult=JSON.stringify(v,null,2);$("viExport").disabled=$("viCopy").disabled=false;return lastResult});
 $("viPack").onclick=()=>act(text=>{if(text.length>4096)throw Error("Giới hạn 4096 ký tự");const packed=vi.pack(text);if(packed.length>49152)throw Error("Gói vượt giới hạn Studio");return packed});
 $("viUnpack").onclick=()=>act(text=>vi.unpack(text));
 $("viRun").click();
}else $("oracleState").textContent="FAIL · Không khởi tạo được converter nhúng. Kiểm tra SHA-256/SRI hoặc mở qua localhost/HTTPS.";
})();
