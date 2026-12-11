#!/usr/bin/env node
"use strict";
const fs=require("node:fs"), crypto=require("node:crypto"), path=require("node:path"), Module=require("node:module");
const b=require("./src/batrit.cjs");
const HASH="8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708";
function oracle(file){
 const data=fs.readFileSync(file);
 if(crypto.createHash("sha256").update(data).digest("hex")!==HASH)throw Error("CVNSS oracle fingerprint mismatch");
 // Compile exactly the verified bytes, not a second read of the path.
 const m=new Module(path.resolve(file),module);m.filename=path.resolve(file);m.paths=[];m._compile(data.toString("utf8"),m.filename);
 const o=m.exports;if(o.VERSION!=="5.0.0-audit-safe"||!o.selfTest().ok)throw Error("oracle self-test failed");return o;
}
function main(){
 const [cmd,...args]=process.argv.slice(2);
 const grouped=args[0]==="--grouped";if(grouped)args.shift();
 const out=s=>process.stdout.write(grouped?b.format(s)+"\n":s);
 const exact=n=>{if(args.length!==n)throw Error("wrong argument count")};
 const read=f=>{const data=fs.readFileSync(f==="-"?0:f);if(data.length>b.MAX*8)throw Error("input limit");return data};
 const str=f=>b.fromUtf8(read(f));
 switch(cmd){
 case "encode":exact(2);out(b.encode(args[0],args[1]));break;
 case "decode":exact(2);process.stdout.write(b.decode(args[0],args[1]));break;
 case "encode-file":exact(1);out(b.bytes(read(args[0])));break;
 case "decode-file":exact(1);process.stdout.write(b.unbytes(str(args[0])));break;
 case "assemble":exact(1);out(b.assemble(str(args[0])));break;
 case "run":exact(1);out(b.run(str(args[0])));break;
 case "number":exact(1);process.stdout.write(String(b.unsign(b.parse(args[0]))));break;
 case "vi":{exact(2);const cvss=oracle(args[0]).fromCqn(args[1]).cvss;out(b.encode("cvss",cvss));break;}
 case "cqn":exact(2);process.stdout.write(oracle(args[0]).fromCvss(b.decode("cvss",args[1])).cqn);break;
 case "vi-pack":{exact(2);const o=oracle(args[0]);out(b.utf8(JSON.stringify({abi:b.VERSION,oracle:HASH,source:args[1],cvss:o.fromCqn(args[1]).cvss})));break;}
 case "vi-unpack":{exact(2);const o=oracle(args[0]),v=JSON.parse(b.decode("utf8",str(args[1])));if(v?.abi!==b.VERSION||v.oracle!==HASH||typeof v.source!=="string"||typeof v.cvss!=="string"||o.fromCqn(v.source).cvss!==v.cvss)throw Error("invalid projection");process.stdout.write(v.source);break;}
 default:throw Error("encode/decode PROFILE TEXT | encode-file/decode-file FILE | assemble/run FILE | number TRITS | vi/cqn ORACLE TEXT | vi-pack/vi-unpack ORACLE TEXT_OR_FILE");
 }
}
try{main()}catch(e){process.stderr.write("BaTrit: "+e.message+"\n");process.exitCode=1}
