"use strict";
function core(){
 const VERSION="1.0.0", ALPHABET="abcdefghijklmnopqrstuvwxyz ", NUMERIC="0123456789ABCDEFGHIJKLMNOPQ", MAX=1048576;
 const need=(ok,msg)=>{if(!ok)throw Error(msg)};
 const range=(n,a,b)=>Number.isInteger(n)&&n>=a&&n<=b;
 function digit(n){need(range(n,0,26),"digit range");return [Math.floor(n/9),Math.floor(n/3)%3,n%3].map(x=>"-0+"[x]).join("")}
 function index(t){need(typeof t==="string"&&t.length===3&&/^[+0-]{3}$/.test(t),"invalid tryte");return [...t].reduce((n,c)=>n*3+"-0+".indexOf(c),0)}
 function parse(s){need(typeof s==="string"&&s.length<=MAX*8&&/^[+0 \t\r\n-]*$/.test(s),"invalid trit stream");s=s.replace(/[ \t\r\n]/g,"");need(s.length%3===0,"incomplete tryte");return s}
 function text(s,alphabet=ALPHABET){need(typeof s==="string"&&s.length<=MAX,"text limit");return Array.from(s,c=>{const i=alphabet.indexOf(c);need(i>=0,"outside alphabet");return digit(i)}).join("")}
 function untext(s,alphabet=ALPHABET){s=parse(s);need(s.length<=MAX*3,"text limit");let out="";for(let i=0;i<s.length;i+=3)out+=alphabet[index(s.slice(i,i+3))];return out}
 function bytes(b){need(b instanceof Uint8Array&&b.length<=MAX,"byte limit");return Array.from(b,x=>digit(Math.floor(x/27))+digit(x%27)).join("")}
 function unbytes(s){s=parse(s);need(s.length%6===0&&s.length<=MAX*6,"byte width/limit");const b=new Uint8Array(s.length/6);for(let i=0;i<s.length;i+=6){const v=27*index(s.slice(i,i+3))+index(s.slice(i+3,i+6));need(v<=255,"byte overflow");b[i/6]=v}return b}
 function utf8(s){need(typeof s==="string"&&s.length<=MAX,"text limit");const b=new TextEncoder().encode(s);need(fromUtf8(b)===s,"invalid Unicode");return bytes(b)}
 function fromUtf8(b){return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(b)}
 function ascii(s){need(typeof s==="string"&&/^[\x00-\x7f]*$/.test(s),"not ASCII");return utf8(s)}
 function unascii(s){const b=unbytes(s);need(b.every(x=>x<128),"not ASCII");return fromUtf8(b)}
 function encode(profile,s){switch(profile){case "base27":case "cvss":return text(s);case "numeric27":return text(s,NUMERIC);case "ascii":return ascii(s);case "utf8":return utf8(s);default:throw Error("unknown profile")}}
 function decode(profile,s){switch(profile){case "base27":case "cvss":return untext(s);case "numeric27":return untext(s,NUMERIC);case "ascii":return unascii(s);case "utf8":return fromUtf8(unbytes(s));default:throw Error("unknown profile")}}
 function signed(n){need(range(n,-364,364),"signed six-trit overflow");const x=n+364;return digit(Math.floor(x/27))+digit(x%27)}
 function unsign(s){need(typeof s==="string"&&s.length===6,"invalid signed word");return 27*index(s.slice(0,3))+index(s.slice(3))-364}
 const OPS=Object.freeze({HALT:0,PUSH:1,ADD:2,SUB:3,MUL:4,NEG:5,EMIT:6,DUP:7,DROP:8});
 function assemble(source){need(typeof source==="string"&&source.length<=MAX,"source limit");let out="";for(const line of source.split(/\r?\n/)){const l=line.trim();if(!l)continue;const [op,...args]=l.split(/[ \t]+/);need(Object.hasOwn(OPS,op),"unknown opcode");out+=digit(OPS[op]);if(op==="PUSH"){need(args.length===1&&/^-?(0|[1-9]\d{0,2})$/.test(args[0]),"PUSH argument");out+=signed(Number(args[0]))}else need(args.length===0,"unexpected operand")}validate(out);return out}
 function validate(code){code=parse(code);let depth=0,emits=0;const ins=[];for(let p=0;p<code.length;){need(ins.length<100000,"instruction limit");const op=index(code.slice(p,p+3));p+=3;need(op<=8,"reserved opcode");let arg;if(op===0){need(p===code.length,"trailing instructions");ins.push([op]);return ins}if(op===1){arg=unsign(code.slice(p,p+6));p+=6;depth++}else if(op>=2&&op<=4){need(depth>=2,"stack underflow");depth--}else if(op===5){need(depth>=1,"stack underflow")}else if(op===6||op===8){need(depth>=1,"stack underflow");depth--;if(op===6)need(++emits<=65536,"output limit")}else if(op===7){need(depth>=1,"stack underflow");depth++}need(depth<=4096,"stack limit");ins.push([op,arg])}throw Error("missing HALT")}
 function run(code){const ins=validate(code),stack=[],out=[];const push=n=>{need(range(n,-364,364),"arithmetic overflow");stack.push(n)};for(const [op,arg] of ins){if(op===0)break;if(op===1)push(arg);else if(op>=2&&op<=4){const b=stack.pop(),a=stack.pop();push(op===2?a+b:op===3?a-b:a*b)}else if(op===5)push(-stack.pop());else if(op===6)out.push(signed(stack.pop()));else if(op===7)push(stack[stack.length-1]);else stack.pop()}return out.join("")}
 function format(s){s=parse(s);return s.match(/.{3}/g)?.join(" ")??""}
 return {VERSION,ALPHABET,NUMERIC,MAX,digit,index,parse,encode,decode,bytes,unbytes,utf8,fromUtf8,signed,unsign,OPS,assemble,validate,run,format};
}
const BaTritCore=Object.freeze(core());
if(typeof module!=="undefined"&&module.exports)module.exports=BaTritCore;
