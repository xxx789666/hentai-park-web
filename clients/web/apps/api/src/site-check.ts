// 每天替用户把每个站点走一遍：列表、详情、封面、影片或正文。只记步骤与错误代码，不记作品，也不写入书库。
import {toPluginError} from '@hentai-park/source-contract';
import type {CatalogHost} from './catalog.js';

type Row=Record<string,unknown>;
type SiteRecord=ReturnType<CatalogHost['registry']['list']>[number];
export type SiteStep='list'|'detail'|'cover'|'content';
/** login/verify 需要用户自己处理，limited 是站点要求放慢，都不算损坏；skipped 是没有列表可读的站点。 */
export type SiteStatus='ok'|'broken'|'login'|'verify'|'limited'|'skipped';
export type SiteResult={source:string;name:string;status:SiteStatus;step?:SiteStep;code?:string};
export type SiteReport={items:SiteResult[]};
export interface SiteCheckCatalog {
  host:Pick<CatalogHost,'registry'|'fetchResource'|'mediaContext'>;
  invoke(source:string,method:string,params?:unknown,signal?:AbortSignal,deadlineAt?:number):Promise<unknown>;
}
export type SiteCheckOptions={
  enabled?:(source:string)=>boolean;signal?:AbortSignal;progress?:(done:number,total:number)=>void;
  lanes?:number;stepMs?:number;retryAfterMs?:number;
};

const problem=(code:string)=>Object.assign(new Error(code),{code});
const row=(value:unknown):Row=>{if(!value||typeof value!=='object'||Array.isArray(value))throw problem('PARSE');return value as Row;};
const offlineCodes=['NETWORK','TIMEOUT'],loginCodes=['AUTH','LOGIN_REQUIRED'],verifyCodes=['CLOUDFLARE','CONFIRM_REQUIRED','VERIFICATION_REQUIRED'];
class StepError extends Error {
  readonly step:SiteStep;readonly code:string;
  constructor(step:SiteStep,code:string){super(code);this.step=step;this.code=code;}
}
const errorCode=(error:unknown)=>(error as {code?:unknown}|null)?.code==='EMPTY'?'EMPTY':toPluginError(error).code;

function listed(value:unknown):Row[]{
  const raw=row(value),groups:unknown[]=Array.isArray(raw.sections)?raw.sections.map(section=>row(section).items):[];
  if(Array.isArray(raw.items))groups.push(raw.items);
  if(!groups.length||groups.some(group=>!Array.isArray(group)))throw problem('PARSE');
  return (groups as unknown[][]).flat().map(row);
}
/** 一部作品下架不代表站点坏了，所以从列表前、中、后各挑一部。 */
function samples(items:Row[]):Row[]{
  return [...new Set([0,Math.floor(items.length/2),items.length-1])].map(index=>items[index]!);
}

async function checkSite(catalog:SiteCheckCatalog,{source,manifest}:SiteRecord,signal:AbortSignal|undefined,stepMs:number):Promise<void>{
  const can=(manifest.capabilities??{}) as Record<string,unknown>;
  const attempt=async<T>(step:SiteStep,work:(active:AbortSignal,deadlineAt:number)=>Promise<T>):Promise<T>=>{
    const timeout=AbortSignal.timeout(stepMs),active=signal?AbortSignal.any([signal,timeout]):timeout;
    try{return await work(active,Date.now()+stepMs);}
    catch(error){signal?.throwIfAborted();throw new StepError(step,timeout.aborted?'TIMEOUT':errorCode(error));}
  };
  const load=async(url:string,active:AbortSignal,options:{image?:boolean;range?:string;mediaContext?:string})=>{
    const response=await catalog.host.fetchResource!(source,url,{signal:active,...options});
    const reader=response.body?.getReader();
    // 与播放时一致：416 表示服务器在，只是不接受这个范围。
    try{if(response.status===416)return;if(!response.ok)throw problem('HTTP');if(!(await reader?.read())?.value?.length)throw problem('EMPTY');}
    finally{await reader?.cancel().catch(()=>{});}
  };
  const works=await attempt('list',async(active,deadlineAt)=>{
    const key=manifest.defaultFeed??manifest.feeds?.[0]?.key;
    const items=listed(await catalog.invoke(source,'feed',{key,page:1,options:{}},active,deadlineAt));
    if(!items.length)throw problem('EMPTY');
    return items;
  });
  const checkWork=async(work:Row)=>{
    const id=String(work.id??work.workId),method=manifest.metadataOnly?'metadataDetail':'detail';
    const detail=can[method]===true
      ?await attempt('detail',async(active,deadlineAt)=>row(await catalog.invoke(source,method,{id},active,deadlineAt))):{};
    const image=[work.cover,detail.cover].find(value=>typeof value==='string'&&value.startsWith('https:')) as string|undefined;
    if(image&&catalog.host.fetchResource)await attempt('cover',active=>load(image,active,{image:true}));
    if(manifest.metadataOnly||can[method]!==true)return;
    // 音声目录要逐层展开，这里只确认详情。
    if(detail.voiceRoot&&(detail.voiceRoot as Row).type==='directory')return;
    const kind=String(detail.mediaKind??work.mediaKind??manifest.type);
    const chapters:unknown[]=Array.isArray(detail.chapters)?detail.chapters:[{id:detail.singleChapterId??'_'}];
    const read=(name:string,use:(value:unknown,active:AbortSignal,deadlineAt:number)=>Promise<void>|void)=>attempt('content',async(active,deadlineAt)=>{
      if(!chapters.length)throw problem('EMPTY');
      const chapterId=String(row(chapters[0]).id);
      await use(await catalog.invoke(source,name,{id,chapterId,episodeId:chapterId},active,deadlineAt),active,deadlineAt);
    });
    if((kind==='video'||kind==='voice')&&can.videos===true){
      await read('videos',async(value,active,deadlineAt)=>{
        if(!Array.isArray(value)||!value.length)throw problem('EMPTY');
        if(!catalog.host.fetchResource)return;
        // 播放器会依序换线路，只要有一条能读就算正常；每条平分剩余时间，避免卡在第一条。
        const options=value.map(row),lines=[...options.filter(line=>line.preferred===true),...options.filter(line=>line.preferred!==true)].slice(0,4);
        const until=Date.now()+(deadlineAt-Date.now())*.9;let last:unknown;
        for(const [index,line] of lines.entries()){
          if(typeof line.url!=='string'){last=problem('PARSE');continue;}
          if(line.hls)return;
          const slice=AbortSignal.timeout(Math.max(1,Math.round((until-Date.now())/(lines.length-index))));
          try{return await load(line.url,AbortSignal.any([active,slice]),{range:'bytes=0-1023',mediaContext:catalog.host.mediaContext?.(source,line)});}
          catch(error){if(active.aborted)throw error;last=slice.aborted?problem('TIMEOUT'):error;}
        }
        throw last;
      }).catch(error=>{
        // 只能在原站网页播放的作品由插件回报 UNSUPPORTED，这是正常结果。
        if(!(error instanceof StepError)||error.code!=='UNSUPPORTED'||can.webVideo!==true)throw error;
      });
    }else if(kind==='novel'&&can.textChapter===true){
      await read('textChapter',value=>{
        const text=row(value);
        if(!(Array.isArray(text.paragraphs)?text.paragraphs.length:text.content??text.text))throw problem('EMPTY');
      });
    }else if(kind==='comic'&&can.chapter===true){
      await read('chapter',value=>{
        const pages=row(value).pages;
        if(!Array.isArray(pages)||!pages.length)throw problem('EMPTY');
      });
    }
  };
  let failure:unknown;
  for(const work of samples(works)){
    try{await checkWork(work);return;}
    catch(error){signal?.throwIfAborted();failure??=error;}
  }
  throw failure;
}

const wait=(ms:number,signal?:AbortSignal)=>new Promise<void>((resolve,reject)=>{
  if(signal?.aborted)return reject(signal.reason);
  const stop=()=>{clearTimeout(timer);reject(signal!.reason);};
  const timer=setTimeout(()=>{signal?.removeEventListener('abort',stop);resolve();},ms);
  signal?.addEventListener('abort',stop,{once:true});
});

export async function checkSites(catalog:SiteCheckCatalog,options:SiteCheckOptions={}):Promise<SiteReport>{
  const {signal,lanes=3,stepMs=25_000,retryAfterMs=30_000}=options;
  const records=catalog.host.registry.list().filter(record=>record.enabled&&(options.enabled?.(record.source)??true));
  const results=new Map<string,SiteResult>();
  const pass=async(list:SiteRecord[],settled:(result:SiteResult)=>void)=>{
    const queue=list.slice();
    await Promise.all(Array.from({length:Math.min(lanes,queue.length)},async()=>{
      for(let record=queue.shift();record;record=queue.shift()){
        signal?.throwIfAborted();
        const base={source:record.source,name:record.manifest.name};
        let result:SiteResult;
        if(record.manifest.capabilities?.feed!==true)result={...base,status:'skipped'};
        else try{await checkSite(catalog,record,signal,stepMs);result={...base,status:'ok'};}
        catch(error){
          signal?.throwIfAborted();
          const step=error instanceof StepError?error.step:'list',code=error instanceof StepError?error.code:errorCode(error);
          result={...base,status:loginCodes.includes(code)?'login':verifyCodes.includes(code)?'verify':code==='RATE_LIMITED'?'limited':'broken',step,code};
        }
        results.set(record.source,result);settled(result);
      }
    }));
  };
  let done=0;
  options.progress?.(0,records.length);
  // 失败的站点稍后会再试一次，先不算完成。
  await pass(records,result=>{if(result.status!=='broken')options.progress?.(++done,records.length);});
  const again=records.filter(record=>results.get(record.source)?.status==='broken');
  // 连不上的站点可能只是这台电脑断网，再读一两个刚才有回应的站点来分辨。未登录的站点不联网就会回报，不能当作证据。
  const offline=async()=>{
    const lost=[...results.values()].filter(item=>item.status==='broken'&&offlineCodes.includes(item.code!));
    if(!lost.length)return false;
    const others=records.filter(record=>!['skipped','login'].includes(results.get(record.source)!.status)&&!lost.some(item=>item.source===record.source));
    if(!others.length)return lost.length>1;
    const fine=(record:SiteRecord)=>Number(results.get(record.source)!.status==='ok');
    const witness=others.sort((a,b)=>fine(b)-fine(a)).slice(0,2);
    for(const record of witness){
      try{await checkSite(catalog,record,signal,stepMs);return false;}
      catch(error){signal?.throwIfAborted();if(!(error instanceof StepError)||!offlineCodes.includes(error.code))return false;}
    }
    return true;
  };
  if(again.length){
    await wait(retryAfterMs,signal);
    await pass(again,()=>options.progress?.(++done,records.length));
  }
  // 所有站点都连不上时是这台电脑没有网络，不能说站点全坏了。
  if(await offline())throw problem('NETWORK');
  return {items:records.map(record=>results.get(record.source)!)};
}
