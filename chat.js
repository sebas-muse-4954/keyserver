// chat.js — chat privado Sebas <-> LIB2 MODS por nuestro servidor
const CHAT_TOKEN = "64679c74339cb29535d1025056ba4be4";
function sendJson(res, code, obj){res.writeHead(code,{"Content-Type":"application/json"});res.end(JSON.stringify(obj));}
function readBody(req){return new Promise((resolve,reject)=>{const c=[];let s=0;req.on("data",d=>{s+=d.length;if(s>20000){reject(new Error("big"));req.destroy();return;}c.push(d);});req.on("end",()=>resolve(Buffer.concat(c).toString("utf8")));req.on("error",reject);});}
async function loadMsgs(sb){const rows=await sb("GET","config","?key=eq.chat_lib2_msgs&select=value&limit=1");try{return JSON.parse(rows[0].value)||[];}catch{return[];}}
async function saveMsgs(sb,msgs){await sb("POST","config","",{key:"chat_lib2_msgs",value:JSON.stringify(msgs.slice(-200))},{"Prefer":"resolution=merge-duplicates"});}
async function chatHandler(req,res,p,sb){
  if(!p.startsWith("/chat/")) return false;
  if(req.headers["x-chat-token"]!==CHAT_TOKEN){sendJson(res,401,{ok:false});return true;}
  try{
    if(p==="/chat/list"&&req.method==="GET"){sendJson(res,200,{ok:true,msgs:await loadMsgs(sb)});return true;}
    if(p==="/chat/send"&&req.method==="POST"){
      const b=JSON.parse(await readBody(req)||"{}");
      const text=String(b.text||"").slice(0,1000).trim();
      const from=b.from==="lib2"?"lib2":"sebas";
      if(!text){sendJson(res,400,{ok:false});return true;}
      const msgs=await loadMsgs(sb);
      msgs.push({from,text,at:Date.now()});
      await saveMsgs(sb,msgs);
      sendJson(res,200,{ok:true});return true;
    }
  }catch(e){sendJson(res,500,{ok:false,error:"chat"});return true;}
  sendJson(res,404,{ok:false});return true;
}
module.exports={chatHandler};
