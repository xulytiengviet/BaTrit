"use strict";
(function(root,factory){
 if(typeof module!=="undefined"&&module.exports){
  const fs=require("node:fs"),crypto=require("node:crypto"),Module=require("node:module");
  const filename=require.resolve("./cvnss-converter.js"),data=fs.readFileSync(filename);
  if(crypto.createHash("sha256").update(data).digest("hex")!=="8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708")throw Error("CVNSS converter SHA-256 mismatch");
  const m=new Module(filename,module);m.filename=filename;m.paths=[];m._compile(data.toString("utf8"),filename);
  module.exports=factory(require("./batrit.cjs"),m.exports);
 }else root.BaTritVietnamese=factory(BaTritCore,root.CVNSSConverter);
})(globalThis,function(b,o){
 const HASH="8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708";
 if(!o||o.VERSION!=="5.0.0-audit-safe")throw Error("Embedded CVNSS version mismatch");
 const audit=o.selfTest();
 if(!audit.ok||audit.tests!==23)throw Error("Embedded CVNSS self-test failed");
 function checked(s){b.utf8(s);return s}
 function convert(mode,text){checked(text);if(mode!=="cqn"&&mode!=="cvss")throw Error("Invalid CVNSS mode");
  const v=mode==="cqn"?o.fromCqn(text):o.fromCvss(text);let compact3=null;
  try{compact3=b.encode("cvss",v.cvss)}catch{}
  return {cqn:v.cqn,cvss:v.cvss,compact3,batrit6:b.utf8(v.cvss),canonical:true};
 }
 function pack(source){checked(source);return b.utf8(JSON.stringify({abi:b.VERSION,oracle:HASH,source,cvss:o.fromCqn(source).cvss}))}
 function unpack(trits){const v=JSON.parse(b.decode("utf8",trits));if(v?.abi!==b.VERSION||v.oracle!==HASH||typeof v.source!=="string"||typeof v.cvss!=="string"||o.fromCqn(v.source).cvss!==v.cvss)throw Error("Invalid CVNSS projection");return checked(v.source)}
 return Object.freeze({HASH,VERSION:o.VERSION,tests:audit.tests,convert,pack,unpack,fromCqn:s=>o.fromCqn(checked(s)),fromCvss:s=>o.fromCvss(checked(s)),audit:()=>o.audit()});
});
