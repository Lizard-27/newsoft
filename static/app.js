const rhythm = document.querySelector('[name=rhythm]');
if (rhythm) {
  const gaps = [];
  let previous;
  document.querySelector('[name=password]').addEventListener('keydown', event => {
    const now = performance.now();
    if (previous && now - previous < 2000) gaps.push(now - previous);
    previous = now;
    if (gaps.length >= 5) rhythm.value = Math.round(gaps.reduce((a,b)=>a+b)/gaps.length);
  });
}
for (const form of document.querySelectorAll('[data-key]')) {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const path = form.dataset.key;
    try {
      const response = await fetch(path, {method:'POST',body:new FormData(form)});
      const data = await response.json();
      const create = path === '/key';
      const publicKey = create ? PublicKeyCredential.parseCreationOptionsFromJSON(data)
                               : PublicKeyCredential.parseRequestOptionsFromJSON(data);
      const cred = create ? await navigator.credentials.create({publicKey})
                          : await navigator.credentials.get({publicKey});
      const result = await fetch(path, {method:'POST',body:JSON.stringify(cred.toJSON()),
        headers:{'Content-Type':'application/json','X-CSRFToken':form.elements.csrf_token.value}});
      if (!(await result.json()).ok) throw Error();
      location.assign('/account');
    } catch {
      alert('Passkey unavailable. Check your password, device and browser. Use localhost:54321.');
    }
  });
}
