const GH_API = "https://api.github.com";

function json(data, status=200) { return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8" } }); }
function githubHeaders(token) { return { accept: "application/vnd.github+json", authorization: `Bearer ${token}`, "x-github-api-version": "2026-03-10", "user-agent": "Disscova-GitHub-Push" }; }
function cookie(name, value, maxAge=3600) { return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`; }
function base64url(bytes) { let s=""; for(let i=0;i<bytes.length;i+=0x8000)s+=String.fromCharCode(...bytes.subarray(i,i+0x8000)); return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,""); }
async function signState(payload, secret) { const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]); const sig=await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(payload)); return `${payload}.${base64url(new Uint8Array(sig))}`; }
async function verifyState(state, secret) { try { const parts=state.split("."); if(parts.length!==3)return false; const [nonce,timestamp,signature]=parts; const issued=Number(timestamp),now=Date.now(); if(!nonce||!signature||!Number.isFinite(issued)||issued>now+60000||now-issued>600000)return false; const expected=(await signState(`${nonce}.${timestamp}`,secret)).split(".").pop(); if(expected.length!==signature.length)return false; let diff=0; for(let i=0;i<expected.length;i++)diff|=expected.charCodeAt(i)^signature.charCodeAt(i); return diff===0; } catch(_){return false;} }
function redirectResponse(location) { return new Response(null,{status:302,headers:{Location:location}}); }

export default { async fetch(request, env) {
  const url=new URL(request.url);
  try {
    if(url.pathname==="/api/config") return json({configured:Boolean(env.GITHUB_CLIENT_ID&&env.GITHUB_CLIENT_SECRET)});
    if(url.pathname==="/auth/github") {
      if(!env.GITHUB_CLIENT_ID||!env.GITHUB_CLIENT_SECRET)return json({error:"GitHub OAuth is not configured."},500);
      const nonce=base64url(crypto.getRandomValues(new Uint8Array(24))), timestamp=String(Date.now());
      const state=await signState(`${nonce}.${timestamp}`,env.GITHUB_CLIENT_SECRET);
      const redirect=env.GITHUB_REDIRECT_URI||`${url.origin}/auth/callback`;
      const auth=new URL("https://github.com/login/oauth/authorize");
      auth.searchParams.set("client_id",env.GITHUB_CLIENT_ID); auth.searchParams.set("redirect_uri",redirect); auth.searchParams.set("scope","repo"); auth.searchParams.set("state",state);
      return redirectResponse(auth.toString());
    }
    if(url.pathname==="/auth/callback") {
      const code=url.searchParams.get("code"),state=url.searchParams.get("state");
      if(!code||!state||!env.GITHUB_CLIENT_ID||!env.GITHUB_CLIENT_SECRET)return new Response("Invalid GitHub authorization request.",{status:400});
      if(!(await verifyState(state,env.GITHUB_CLIENT_SECRET)))return new Response("Invalid or expired GitHub authorization state.",{status:400});
      const redirect=env.GITHUB_REDIRECT_URI||`${url.origin}/auth/callback`;
      const tokenRes=await fetch("https://github.com/login/oauth/access_token",{method:"POST",headers:{accept:"application/json","content-type":"application/json","user-agent":"Disscova-GitHub-Push"},body:JSON.stringify({client_id:env.GITHUB_CLIENT_ID,client_secret:env.GITHUB_CLIENT_SECRET,code,redirect_uri:redirect})});
      const tokenText=await tokenRes.text(); let token; try{token=JSON.parse(tokenText);}catch(_){return new Response(`GitHub token response was not JSON (HTTP ${tokenRes.status}).`,{status:502});}
      if(!tokenRes.ok||!token.access_token)return json({error:"GitHub authorization failed.",details:token},400);
      return new Response(null,{status:302,headers:{Location:`${url.origin}/?connected=1`,"Set-Cookie":cookie("gh_token",token.access_token,28800)}});
    }
    const token=request.headers.get("cookie")?.match(/(?:^|; )gh_token=([^;]+)/)?.[1], decodedToken=token?decodeURIComponent(token):null;
    if(url.pathname==="/auth/status") { if(!decodedToken)return json({connected:false}); const r=await fetch(`${GH_API}/user`,{headers:githubHeaders(decodedToken)}); if(!r.ok)return json({connected:false}); const user=await r.json(); return json({connected:true,user:{login:user.login,name:user.name,avatar_url:user.avatar_url}}); }
    if(url.pathname==="/api/repos") { if(!decodedToken)return json({error:"Not connected to GitHub."},401); const r=await fetch(`${GH_API}/user/repos?per_page=100&sort=updated`,{headers:githubHeaders(decodedToken)}); return new Response(await r.text(),{status:r.status,headers:{"content-type":"application/json"}}); }
    if(url.pathname==="/auth/logout") return new Response(null,{status:302,headers:{Location:"/","Set-Cookie":cookie("gh_token","",0)}});
    if(url.pathname==="/api/push"&&request.method==="POST") {
      if(!decodedToken)return json({error:"Not connected to GitHub."},401); const body=await request.json(),{owner,repo,branch,message,files}=body||{};
      if(!owner||!repo||!branch||!message||!Array.isArray(files)||!files.length)return json({error:"Missing repository, branch, commit message, or files."},400);
      if(files.length>100)return json({error:"For safety, push no more than 100 files at once in this MVP."},400); const results=[];
      for(const file of files){ if(!file.path||typeof file.contentBase64!=="string")continue; const cleanPath=file.path.replace(/^\/+/,"").replace(/\.\.\//g,""); if(!cleanPath||cleanPath.startsWith(".git/"))continue; const existing=await fetch(`${GH_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${cleanPath}?ref=${encodeURIComponent(branch)}`,{headers:githubHeaders(decodedToken)}); let sha; if(existing.ok)sha=(await existing.json()).sha; const put=await fetch(`${GH_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${cleanPath}`,{method:"PUT",headers:{...githubHeaders(decodedToken),"content-type":"application/json"},body:JSON.stringify({message,content:file.contentBase64,branch,...(sha?{sha}:{})})}); if(!put.ok)return json({error:"Push stopped on "+cleanPath,detail:await put.text(),completed:results},put.status); results.push(cleanPath); }
      return json({success:true,pushed:results});
    }
    return env.ASSETS.fetch(request);
  } catch(error) { console.error("Disscova GitHub Push Worker error:",error); return json({error:"Worker error",message:error instanceof Error?error.message:String(error)},500); }
} };
