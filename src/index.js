const GH_API = "https://api.github.com";

function json(data, status=200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {"content-type":"application/json; charset=utf-8"}
  });
}

function githubHeaders(token) {
  return {
    "accept": "application/vnd.github+json",
    "authorization": `Bearer ${token}`,
    "x-github-api-version": "2026-03-10",
    "user-agent": "Disscova-GitHub-Push"
  };
}

function cookie(name, value, maxAge=3600) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/config") {
      return json({configured: Boolean(env.GITHUB_CLIENT_ID)});
    }

    if (url.pathname === "/auth/github") {
      if (!env.GITHUB_CLIENT_ID) return json({error:"GitHub OAuth is not configured."}, 500);
      const state = crypto.randomUUID();
      const redirect = env.GITHUB_REDIRECT_URI || `${url.origin}/auth/callback`;
      const auth = new URL("https://github.com/login/oauth/authorize");
      auth.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
      auth.searchParams.set("redirect_uri", redirect);
      auth.searchParams.set("scope", "repo");
      auth.searchParams.set("state", state);
      return new Response(null, {status:302, headers:{
        "location":auth.toString(),
        "set-cookie":cookie("gh_oauth_state", state, 600)
      }});
    }

    if (url.pathname === "/auth/callback") {
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const stateCookie = request.headers.get("cookie")?.match(/(?:^|; )gh_oauth_state=([^;]+)/)?.[1];
      if (!code || !state || !stateCookie || decodeURIComponent(stateCookie) !== state) {
        return new Response("Invalid GitHub authorization state.", {status:400});
      }
      const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
        method:"POST",
        headers:{"accept":"application/json","content-type":"application/json"},
        body:JSON.stringify({
          client_id: env.GITHUB_CLIENT_ID,
          client_secret: env.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: env.GITHUB_REDIRECT_URI || `${url.origin}/auth/callback`
        })
      });
      const token = await tokenRes.json();
      if (!token.access_token) return json({error:"GitHub authorization failed.", details:token}, 400);
      const response = Response.redirect(`${url.origin}/?connected=1`, 302);
      response.headers.append("set-cookie", cookie("gh_token", token.access_token, 28800));
      response.headers.append("set-cookie", cookie("gh_oauth_state", "", 0));
      return response;
    }

    const token = request.headers.get("cookie")?.match(/(?:^|; )gh_token=([^;]+)/)?.[1];
    const decodedToken = token ? decodeURIComponent(token) : null;

    if (url.pathname === "/auth/status") {
      if (!decodedToken) return json({connected:false});
      const r = await fetch(`${GH_API}/user`, {headers:githubHeaders(decodedToken)});
      if (!r.ok) return json({connected:false});
      const user = await r.json();
      return json({connected:true, user:{login:user.login, name:user.name, avatar_url:user.avatar_url}});
    }

    if (url.pathname === "/api/repos") {
      if (!decodedToken) return json({error:"Not connected to GitHub."},401);
      const r = await fetch(`${GH_API}/user/repos?per_page=100&sort=updated`, {headers:githubHeaders(decodedToken)});
      return new Response(await r.text(), {status:r.status, headers:{"content-type":"application/json"}});
    }

    if (url.pathname === "/auth/logout") {
      return new Response(null,{status:302,headers:{
        location:"/",
        "set-cookie":cookie("gh_token","",0)
      }});
    }

    if (url.pathname === "/api/push" && request.method === "POST") {
      if (!decodedToken) return json({error:"Not connected to GitHub."},401);
      const body = await request.json();
      const {owner, repo, branch, message, files} = body || {};
      if (!owner || !repo || !branch || !message || !Array.isArray(files) || !files.length) {
        return json({error:"Missing repository, branch, commit message, or files."},400);
      }
      if (files.length > 100) return json({error:"For safety, push no more than 100 files at once in this MVP."},400);

      const results = [];
      for (const file of files) {
        if (!file.path || typeof file.contentBase64 !== "string") continue;
        const cleanPath = file.path.replace(/^\/+/, "").replace(/\.\.\//g, "");
        if (!cleanPath || cleanPath.startsWith(".git/")) continue;

        const existing = await fetch(`${GH_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${cleanPath}?ref=${encodeURIComponent(branch)}`, {headers:githubHeaders(decodedToken)});
        let sha;
        if (existing.ok) sha = (await existing.json()).sha;

        const payload = {
          message,
          content:file.contentBase64,
          branch,
          ...(sha ? {sha} : {})
        };

        const put = await fetch(`${GH_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${cleanPath}`, {
          method:"PUT",
          headers:{...githubHeaders(decodedToken),"content-type":"application/json"},
          body:JSON.stringify(payload)
        });
        if (!put.ok) {
          const detail = await put.text();
          return json({error:"Push stopped on "+cleanPath, detail, completed:results}, put.status);
        }
        results.push(cleanPath);
      }
      return json({success:true, pushed:results});
    }

    return env.ASSETS.fetch(request);
  }
};
