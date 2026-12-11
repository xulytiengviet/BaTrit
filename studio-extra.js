"use strict";
function extraFactory(a,b,registry){
 const need=(c,m)=>{if(!c)throw Error(m)};
 function external(id,s){
  need(typeof s==="string"&&s.length<=a.LIMIT*12,"Đầu vào quá dài");
  if(id==="b16")s=s.replace(/^\s*0x/i,"");
  if(id==="b2")s=s.replace(/^\s*0b/i,"");
  if(id==="b8")s=s.replace(/^\s*0o/i,"");
  if(["trit","cvss","bilatrit"].includes(id))s=s.replace(/−/g,"-");
  if(id==="b64"||id==="b32"){s=s.replace(/[ \r\n\t]/g,"");const mod=id==="b64"?4:8;if(!s.includes("="))s+="=".repeat((mod-s.length%mod)%mod)}
  if(id==="b64u")s=s.replace(/[ \r\n\t]/g,"").replace(/=+$/,"");
  return a.decode(id,s)
 }
 function candidates(s){const out=[];for(const [id,,name] of a.specs){if(id==="utf8"||id==="ascii")continue;try{const data=external(id,s);out.push({id,name,bytes:data.length,hex:a.encode("b16",data)})}catch{}}return out}
 function disassemble(bytes){need(bytes instanceof Uint8Array&&bytes.length<=a.LIMIT,"Invalid bytecode");const rows=[];for(let i=0;i<bytes.length;){const pc=i,n=bytes[i++],hex=n.toString(16).padStart(2,"0");let name=registry.ops[hex]||"UNKNOWN",arg=new Uint8Array();if(n>=96&&n<=127){const size=n-95;name="PUSH"+size;need(i+size<=bytes.length,"Thiếu dữ liệu PUSH tại byte "+pc);arg=bytes.slice(i,i+size);i+=size}else if(n>=128&&n<=143)name="DUP"+(n-127);else if(n>=144&&n<=159)name="SWAP"+(n-143);rows.push({pc,name,hex:hex.toUpperCase(),trit:b.bytes(Uint8Array.of(n)),operand:a.encode("b16",arg),operandTrit:b.bytes(arg)})}return rows}
 function vmDisassemble(s){return b.validate(s).map(([id,arg])=>({id,name:Object.keys(b.OPS).find(k=>b.OPS[k]===id),trit:b.digit(id),operand:arg===undefined?"":b.signed(arg),value:arg??null}))}
 function tokenTrit(s){return b.utf8(s)}
 return {external,candidates,disassemble,vmDisassemble,tokenTrit}
}
const BaTritExtra=typeof module!=="undefined"&&module.exports?extraFactory(require("./studio-codec.js"),require("./src/batrit.cjs"),require("./bila-registry.js")):extraFactory(BaTritStudio,BaTritCore,BilaRegistry);
if(typeof module!=="undefined"&&module.exports)module.exports=BaTritExtra;
