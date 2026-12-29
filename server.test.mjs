import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {createService} from './server.mjs';
const read=randomBytes(32).toString('base64url'),write=randomBytes(32).toString('base64url');
const sha=x=>createHash('sha256').update(x).digest('hex');
const auth=x=>({authorization:'Bearer '+x});
const payload={v:1,iv:randomBytes(12).toString('base64url'),ct:randomBytes(32).toString('base64url'),tag:randomBytes(16).toString('base64url')};
async function fixture(fn){const s=createService({readHash:sha(read),writeHash:sha(write)});await new Promise(r=>s.listen(0,'127.0.0.1',r));try{await fn('http://127.0.0.1:'+s.address().port);}finally{await new Promise(r=>s.close(r));}}
test('anonymous and wrong role denied; encrypted envelope round trip',()=>fixture(async u=>{
 assert.equal((await fetch(u+'/healthz')).status,200);
 assert.equal((await fetch(u+'/v1/latest')).status,401);
 assert.equal((await fetch(u+'/v1/latest',{headers:auth(write)})).status,401);
 assert.equal((await fetch(u+'/v1/latest',{headers:auth(read)})).status,404);
 const put=(token,data)=>fetch(u+'/v1/latest',{method:'PUT',headers:{...auth(token),'content-type':'application/json'},body:JSON.stringify(data)});
 assert.equal((await put(read,payload)).status,401);
 assert.equal((await put(write,{v:1,iv:'bad',ct:'bad',tag:'bad'})).status,400);
 assert.equal((await put(write,{...payload,unexpected:'raw sensitive'})).status,200);
 const response=await fetch(u+'/v1/latest',{headers:auth(read)});assert.equal(response.status,200);assert.equal(response.headers.get('cache-control'),'no-store');assert.deepEqual(await response.json(),payload);
}));
test('reject missing/equal token hashes',()=>{assert.throws(()=>createService({readHash:'',writeHash:sha(write)}));assert.throws(()=>createService({readHash:sha(read),writeHash:sha(read)}));});
