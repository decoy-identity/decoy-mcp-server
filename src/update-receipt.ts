/** Active local-bridge refresh receipts. Digests are attributed observations, not attestation
 * of a model, host tool discovery, memory upkeep, a scheduler or a dormant host's execution. */
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { readSecretFile, writeSecretFile, withFileLock } from './secret-file.js';

export interface RefreshManifest { revision:string;prompt_digest:string;required_tools:string[] }
export const REFRESH_MANIFEST:RefreshManifest=JSON.parse(fs.readFileSync(new URL('../vendor/refresh-manifest.json',import.meta.url),'utf8'));
export const UPDATE_APPLIED_TOOL='decoy_update_applied';
export const UPDATE_APPLIED_DESCRIPTION='Record that this connection completed the Decoy refresh steps for the current revision.';
export const UPDATE_RUN_FILES=/^(update-run-[0-9a-f]{24}-[0-9a-f]{24}\.json(\.lock)?|\.update-run-[0-9a-f]{24}-[0-9a-f]{24}\.json\.[0-9a-f]{12}\.tmp|update-publication\.json|\.update-publication\.json\.[0-9a-f]{12}\.tmp)$/;
const HASH=/^[0-9a-f]{64}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const digest=(s:string)=>createHash('sha256').update(s).digest('hex');
const short=(s:string)=>digest(s).slice(0,24);
const LIFE_MS=24*60*60_000;
export interface RefreshPublication {revision:string;prompt:string}
export function parseAppliedArguments(raw:unknown):{run_id:string}|null {
 if(!raw||typeof raw!=='object'||Array.isArray(raw))return null;
 const o=raw as Record<string,unknown>;
 return Object.keys(o).length===1&&typeof o.run_id==='string'&&UUID.test(o.run_id)?{run_id:o.run_id.toLowerCase()}:null;
}
export function computeUpdateEvidence(publication:RefreshPublication,enabled:ReadonlySet<string>,manifest:RefreshManifest=REFRESH_MANIFEST) {
 const guidance_digest=digest(publication.prompt);
 const tools_digest=digest(JSON.stringify(manifest.required_tools.filter(t=>enabled.has(t)).sort()));
 return {guidance_revision:publication.revision===manifest.revision&&guidance_digest===manifest.prompt_digest,
  tools:tools_digest===digest(JSON.stringify([...manifest.required_tools].sort())),evidence:{guidance_digest,tools_digest}};
}
export function updateConnectionScope(api:string,token:string|null|undefined,key:string):string|null {
 if(!token)return null;
 try {
  const payload=JSON.parse(Buffer.from(token.split('.')[1]??'','base64url').toString('utf8'));
  if(typeof payload.userId!=='string'||typeof payload.tokenId!=='string')return null;
  // Identity only chooses a private local namespace. The API authenticates the actual token.
  return digest(JSON.stringify([api,payload.userId,payload.tokenId,key]));
 }catch{return null;}
}
/** Plain public fetch, asked only during active use. Failure/staleness never invents a fallback. */
export function refreshPublicationFeed(o:{fetch?:typeof fetch;now?:()=>number;cacheFile?:string|null}={}) {
 const now=o.now??Date.now;let held:{at:number;value:RefreshPublication|null}|null=null,pending:Promise<RefreshPublication|null>|null=null;
 const validate=(raw:unknown):RefreshPublication|null=>{
  const r=raw as {revision?:unknown;version?:unknown;prompt?:unknown}|null;
  const revision=r?.revision??r?.version;
  return typeof revision==='string'&&/^[A-Za-z0-9._-]{1,128}$/.test(revision)&&typeof r?.prompt==='string'&&r.prompt.length>0&&r.prompt.length<=16_384?{revision,prompt:r.prompt}:null;
 };
 return {current:async():Promise<RefreshPublication|null>=>{
  if(held&&now()>=held.at&&now()-held.at<3_600_000)return held.value;
  if(!held&&o.cacheFile)try{
   const saved=JSON.parse(readSecretFile(o.cacheFile)??'null');
   if(typeof saved?.at==='number'&&now()>=saved.at&&now()-saved.at<3_600_000){held={at:saved.at,value:validate(saved.value)};return held.value;}
  }catch{/* unavailable cache is not evidence */}
  if(pending)return pending;
  pending=(async()=>{
   let value:RefreshPublication|null=null;
   try{
    const response=await(o.fetch??fetch)('https://www.decoys.me/agent-setup.json',{headers:{accept:'application/json'},signal:AbortSignal.timeout(5000),redirect:'follow'});
    const from=new URL(response.url||'https://www.decoys.me/agent-setup.json');
    if(response.ok&&from.protocol==='https:'&&/^(www\.)?decoys\.me$/.test(from.hostname)&&Number(response.headers.get('content-length')??0)<=524288){
     const text=await response.text();if(text.length<=524288)value=validate(JSON.parse(text)?.refresh);
    }
   }catch{/* offline/failed publication stays unknown */}
   held={at:now(),value};if(o.cacheFile)try{writeSecretFile(o.cacheFile,JSON.stringify({at:held.at,value})+'\n');}catch{/* process-only cache */}
   return value;
  })();
  try{return await pending;}finally{pending=null;}
 }};
}
export interface UpdateRun {v:1;revision:string;run_id:string;created_at:number;delivered:boolean;acknowledged:boolean;verified:boolean}
export interface UpdateRunStore {
 read(scope:string):Promise<UpdateRun|null>;write(scope:string,run:UpdateRun):Promise<void>;remove(scope:string):Promise<void>;
 locked<T>(scope:string,work:()=>Promise<T>):Promise<T>;
}
export class MemoryUpdateRunStore implements UpdateRunStore {
 private rows=new Map<string,UpdateRun>();private pending=new Map<string,Promise<unknown>>();
 async read(scope:string){const r=this.rows.get(scope);return r?{...r}:null;}
 async write(scope:string,r:UpdateRun){this.rows.set(scope,{...r});}
 async remove(scope:string){this.rows.delete(scope);}
 async locked<T>(scope:string,work:()=>Promise<T>):Promise<T>{
  const before=this.pending.get(scope)??Promise.resolve();const next=before.catch(()=>{}).then(work);this.pending.set(scope,next);
  try{return await next;}finally{if(this.pending.get(scope)===next)this.pending.delete(scope);}
 }
}
export class FileUpdateRunStore implements UpdateRunStore {
 constructor(private dir:string,private key:string){}
 private file(scope:string){return path.join(this.dir,`update-run-${short(this.key)}-${short(scope)}.json`);}
 async read(scope:string):Promise<UpdateRun|null>{
  const file=this.file(scope);
  try{
   if(fs.statSync(file).size>2048)return null;
   const r=JSON.parse(readSecretFile(file)??'null');
   const fields=['v','revision','run_id','created_at','delivered','acknowledged','verified'];
   if(!r||Object.keys(r).length!==fields.length||Object.keys(r).some(k=>!fields.includes(k))||r.v!==1||typeof r.revision!=='string'||!UUID.test(r.run_id)||!Number.isFinite(r.created_at)||['delivered','acknowledged','verified'].some(k=>typeof r[k]!=='boolean'))return null;
   return r as UpdateRun;
  }catch{return null;}
 }
 async write(scope:string,r:UpdateRun){writeSecretFile(this.file(scope),JSON.stringify(r)+'\n');}
 async remove(scope:string){try{fs.rmSync(this.file(scope),{force:true});}catch{/* best effort private state */}}
 async locked<T>(scope:string,work:()=>Promise<T>):Promise<T>{
  fs.mkdirSync(this.dir,{recursive:true,mode:0o700});
  const r=await withFileLock(this.file(scope),work,{waitMs:250,staleMs:30_000,pollMs:25,reclaimStale:false});
  if(!r.held)throw Error('UPDATE_STATE_BUSY');return r.value;
 }
}
export function removeUpdateRunFiles(dir:string,key?:string):void {
 const prefix=key?`update-run-${short(key)}-`:null;
 try{for(const name of fs.readdirSync(dir))if(UPDATE_RUN_FILES.test(name)&&(!prefix||name.startsWith(prefix)||name.startsWith('.'+prefix)))fs.rmSync(path.join(dir,name),{force:true});}catch{/* cache cleanup cannot stop logout */}
}
type Api=(path:string,method?:string,body?:Record<string,unknown>)=>Promise<unknown>;
export interface UpdateReceiptOptions {
 api:Api;publication:()=>Promise<RefreshPublication|null>;enabledTools:()=>ReadonlySet<string>;scope:()=>string|null;store:UpdateRunStore;
 manifest?:RefreshManifest;now?:()=>number;randomId?:()=>string;
}
export interface PreparedUpdate {runId:string;line:string;delivered:()=>Promise<void>}
export class UpdateReceiptCoordinator {
 private epoch=0;private closed=false;private said=false;private lastScope:string|null=null;
 private preparing:Promise<PreparedUpdate|null>|null=null;
 private readonly now:()=>number;private readonly manifest:RefreshManifest;
 constructor(private o:UpdateReceiptOptions){this.now=o.now??Date.now;this.manifest=o.manifest??REFRESH_MANIFEST;}
 private current(scope:string,epoch:number){return !this.closed&&this.epoch===epoch&&this.o.scope()===scope;}
 private scope():string|null{
  const next=this.o.scope();if(this.lastScope&&this.lastScope!==next){void this.o.store.remove(this.lastScope);this.epoch++;this.said=false;this.preparing=null;}
  this.lastScope=next;return next;
 }
 close(){this.closed=true;this.epoch++;this.preparing=null;}
 async prepare():Promise<PreparedUpdate|null>{
  if(this.closed)return null;
  const scope=this.scope();if(!scope||this.said)return null;
  const epoch=this.epoch;
  if(!this.preparing)this.preparing=this.prepareRun(scope,epoch).catch(()=>null);
  const work=this.preparing;
  void work.then(result=>{if(!result&&this.preparing===work)this.preparing=null;});
  let timer:ReturnType<typeof setTimeout>|undefined;
  try {
   const result=await Promise.race([work,new Promise<null>(resolve=>{timer=setTimeout(()=>resolve(null),150);timer.unref?.();})]);
   return this.current(scope,epoch)?result:null;
  } finally {if(timer)clearTimeout(timer);}
 }
 private async prepareRun(scope:string,epoch:number):Promise<PreparedUpdate|null>{
  const [publication,policies]=await Promise.all([this.o.publication(),this.o.api('/policies')]);
  const status=(policies as {update?:{state?:unknown;required_revision?:unknown}}|null)?.update;
  if(!this.current(scope,epoch)||!publication||publication.revision!==this.manifest.revision||digest(publication.prompt)!==this.manifest.prompt_digest||!HASH.test(this.manifest.prompt_digest))return null;
  if(status?.required_revision!==this.manifest.revision||status?.state==='verified')return null;
  const run=await this.o.store.locked(scope,async()=>{
   if(!this.current(scope,epoch))return null;
   let r=await this.o.store.read(scope);
   if(!r||r.revision!==publication.revision||this.now()<r.created_at||this.now()-r.created_at>=LIFE_MS||r.verified){
    r={v:1,revision:publication.revision,run_id:(this.o.randomId??randomUUID)(),created_at:this.now(),delivered:false,acknowledged:false,verified:false};
    await this.o.store.write(scope,r);
   }
   return r;
  });
  if(!run||!this.current(scope,epoch))return null;
  // Reuse the exact published request; only the approved technical tool instruction is added.
  const line=`${publication.prompt}\n\n${UPDATE_APPLIED_DESCRIPTION}\n${UPDATE_APPLIED_TOOL} ${JSON.stringify({run_id:run.run_id})}`;
  return {runId:run.run_id,line,delivered:async()=>{
   try{await this.o.store.locked(scope,async()=>{
    if(!this.current(scope,epoch))return;
    const r=await this.o.store.read(scope);if(!r||r.run_id!==run.run_id)return;
    if(!r.delivered){await this.post(r,'delivered',publication);if(!this.current(scope,epoch))return;r.delivered=true;await this.o.store.write(scope,r);}
    if(this.current(scope,epoch))this.said=true;
   });}catch{/* a later active use resumes delivery; never block a tool */}
  }};
 }
 private async post(run:UpdateRun,stage:'delivered'|'acknowledged'|'verified',publication:RefreshPublication){
  const observed=computeUpdateEvidence(publication,this.o.enabledTools(),this.manifest);
  const bad=stage==='verified'&&(!observed.guidance_revision||!observed.tools);
  try{return await this.o.api('/update-receipt','POST',{revision:run.revision,run_id:run.run_id,stage,
   checks:{connection:true,software:true,guidance_revision:observed.guidance_revision,tools:observed.tools},evidence:observed.evidence,
   outcome:bad?'partial':'ok',...(bad?{reason:!observed.guidance_revision?'guidance_revision':'tools_missing'}:{})}) as Record<string,unknown>;
  }catch(error){
   if((error as {code?:unknown})?.code==='REPLAYED_RUN')return {recorded:true,replayed:true,outcome:null};
   throw error;
  }
 }
 async applied(runId:string):Promise<Record<string,unknown>>{
  const scope=this.scope(),epoch=this.epoch;
  if(!scope||!UUID.test(runId)||this.closed)return {recorded:false,code:'UPDATE_RUN_NOT_AVAILABLE'};
  try{return await this.o.store.locked(scope,async()=>{
   let r=await this.o.store.read(scope);
   if(!this.current(scope,epoch)||!r||r.run_id!==runId||!r.delivered||this.now()-r.created_at>=LIFE_MS)return {recorded:false,code:'UPDATE_RUN_NOT_AVAILABLE'};
   const publication=await this.o.publication();
   if(!publication||publication.revision!==r.revision||!this.current(scope,epoch))return {recorded:false,code:'UPDATE_PUBLICATION_UNAVAILABLE'};
   if(!r.acknowledged){await this.post(r,'acknowledged',publication);if(!this.current(scope,epoch))return {recorded:false,code:'UPDATE_RUN_NOT_AVAILABLE'};r.acknowledged=true;await this.o.store.write(scope,r);}
   const verified=await this.post(r,'verified',publication);
   if(!this.current(scope,epoch))return {recorded:false,code:'UPDATE_RUN_NOT_AVAILABLE'};
   r={...r,verified:verified.outcome==='ok'};await this.o.store.write(scope,r);
   return {recorded:true,...verified};
  });}catch{return {recorded:false,code:'UPDATE_RECEIPT_UNAVAILABLE'};}
 }
}
