// obf.js PACKAGE_DIR PLAIN OUTDIR TAG: one file per setting; no worker processes
const fs=require("fs"),[,,pkg,plain,out,tag]=process.argv,O=require(pkg);const src=fs.readFileSync(plain,"utf8");
const base={compact:true,stringArray:true,stringArrayThreshold:1,seed:7};
const S={b64:{stringArrayEncoding:tag=="old"?"base64":["base64"]},rc4:{stringArrayEncoding:tag=="old"?"rc4":["rc4"]},split:{splitStrings:true,splitStringsChunkLength:4},
 flow:{controlFlowFlattening:true,controlFlowFlatteningThreshold:1,deadCodeInjection:true,deadCodeInjectionThreshold:1},keys:{transformObjectKeys:true,unicodeEscapeSequence:true},
 high:{controlFlowFlattening:true,controlFlowFlatteningThreshold:1,deadCodeInjection:true,deadCodeInjectionThreshold:1,splitStrings:true,splitStringsChunkLength:5,transformObjectKeys:true,numbersToExpressions:true,simplify:true,selfDefending:true,stringArrayEncoding:tag=="old"?"rc4":["rc4"],stringArrayWrappersCount:5,stringArrayWrappersType:"function",stringArrayWrappersChainedCalls:true,stringArrayRotate:true,stringArrayShuffle:true}};
for(const [n,o] of Object.entries(S)){try{fs.writeFileSync(`${out}/${tag}_${n}.js`,O.obfuscate(src,{...base,...o}).getObfuscatedCode());}catch(e){console.log(tag,n,String(e).slice(0,200))}}
