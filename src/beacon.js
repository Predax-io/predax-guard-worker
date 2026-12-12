/**
 * The small first-party script that tells predax.io a page was rendered.
 * No cookie, no identifier, no URL.
 */
function beaconScript(prefix) {
  return `(function(){
try{
  var done=false;
  function go(){
    if(done)return;done=true;
    fetch(${JSON.stringify(prefix + "/nonce")},{credentials:'omit',cache:'no-store'})
      .then(function(r){return r.ok?r.json():null;})
      .then(function(d){
        if(!d||!d.nonce)return;
        return fetch(${JSON.stringify(prefix + "/rendered")},{
          method:'POST',credentials:'omit',cache:'no-store',
          headers:{'content-type':'application/json'},
          body:JSON.stringify({nonce:d.nonce})
        });
      })
      .catch(function(){});
  }
  // After the page is usable, never before: the check-in must not compete with
  // the visitor's own content for bandwidth.
  if('requestIdleCallback' in window){window.requestIdleCallback(go,{timeout:3000});}
  else{setTimeout(go,1200);}
}catch(e){}
})();`;
}
function trapLink(prefix, sig) {
  const href = `${prefix}/t/${encodeURIComponent(sig)}`;
  return `<a href="${href}" rel="nofollow noindex" aria-hidden="true" tabindex="-1" style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">.</a>`;
}
function mergeRobots(origin, prefix) {
  const disallow = `Disallow: ${prefix}/`;
  if (origin === null || !origin.trim()) {
    return `User-agent: *
${disallow}
`;
  }
  if (origin.includes(disallow)) return origin;
  const lines = origin.replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inserted = false;
  for (let i = 0; i < lines.length; i++) {
    out.push(lines[i]);
    if (!inserted && /^\s*user-agent:\s*\*\s*$/i.test(lines[i])) {
      out.push(disallow);
      inserted = true;
    }
  }
  if (!inserted) {
    const body = out.join("\n").replace(/\n*$/, "");
    return `${body}

User-agent: *
${disallow}
`;
  }
  return out.join("\n");
}
export {
  beaconScript,
  mergeRobots,
  trapLink
};
