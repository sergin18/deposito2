const express=require('express'),multer=require('multer'),bcrypt=require('bcryptjs'),crypto=require('crypto');
const {createClient}=require('@supabase/supabase-js');
const sb=createClient(process.env.SUPABASE_URL,process.env.SUPABASE_SERVICE_KEY,{auth:{persistSession:false}});
const BUCKET='produtos';let ready=false;
async function boot(){if(ready)return;
  await sb.storage.createBucket(BUCKET,{public:true,fileSizeLimit:4e6}).catch(()=>{});
  const {count,error:ce}=await sb.from('users').select('id',{count:'exact',head:true});if(ce)throw new Error('Falha ao ler users: '+ce.message);
  if(!count){const p=process.env.ADMIN_PASS;if(!p)throw new Error('Defina ADMIN_PASS');
    const {error:ie}=await sb.from('users').insert({username:process.env.ADMIN_USER||'admin',hash:bcrypt.hashSync(p,10),role:'admin'});if(ie)throw new Error('Falha ao criar admin (confira SUPABASE_SERVICE_KEY): '+ie.message)}
  ready=true}
const app=express();app.set('trust proxy',1);app.use(express.json({limit:'1mb'}));
const wrap=f=>(q,r,n)=>Promise.resolve(f(q,r,n)).catch(e=>{console.error(e);r.status(500).json({error:'Erro no servidor'})});
app.use(wrap(async(q,r,n)=>{await boot();n()}));
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:4e6},fileFilter:(r,f,cb)=>cb(null,['image/jpeg','image/png','image/webp'].includes(f.mimetype))});
const cookie=r=>(r.headers.cookie||'').split(';').map(s=>s.trim().split('=')).find(x=>x[0]==='sid')?.[1];
const auth=wrap(async(req,res,next)=>{const t=cookie(req);let u=null;
  if(t){const {data:s}=await sb.from('sessions').select('expires,users(id,username,role)').eq('token',t).maybeSingle();if(s&&s.expires>Date.now())u=s.users}
  if(!u)return res.status(401).json({error:'Não autorizado'});req.user=u;next()});
const adminOnly=(req,res,next)=>req.user.role==='admin'?next():res.status(403).json({error:'Somente o administrador'});
app.post('/api/login',wrap(async(req,res)=>{const ip=req.ip,since=Date.now()-9e5;
  const {count}=await sb.from('attempts').select('ip',{count:'exact',head:true}).eq('ip',ip).gt('at',since);
  if(count>=8)return res.status(429).json({error:'Muitas tentativas. Aguarde 15 minutos.'});
  const {data:u}=await sb.from('users').select('*').eq('username',String(req.body.username||'')).maybeSingle();
  if(!u||!bcrypt.compareSync(String(req.body.password||''),u.hash)){await sb.from('attempts').insert({ip,at:Date.now()});return res.status(401).json({error:'Usuário ou senha incorretos'})}
  const tok=crypto.randomBytes(32).toString('hex');await sb.from('sessions').insert({token:tok,user_id:u.id,expires:Date.now()+7*864e5});
  res.setHeader('Set-Cookie',`sid=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800; Secure`);res.json({ok:true,role:u.role})}));
app.post('/api/logout',wrap(async(req,res)=>{const t=cookie(req);if(t)await sb.from('sessions').delete().eq('token',t);res.setHeader('Set-Cookie','sid=; Path=/; Max-Age=0');res.json({ok:true})}));
app.get('/api/me',auth,(req,res)=>res.json(req.user));
const pub=r=>({id:r.id,name:r.name,description:r.description,price:Number(r.price),unit:r.unit,category:r.category,stock:r.stock,active:r.active,image:r.image});
app.get('/api/products',wrap(async(req,res)=>{const {data}=await sb.from('products').select('*').eq('active',true).order('name');res.setHeader('Cache-Control','no-store');res.json((data||[]).map(pub))}));
app.get('/api/admin/products',auth,wrap(async(req,res)=>{const {data}=await sb.from('products').select('*').order('name');res.json((data||[]).map(pub))}));
const bool=v=>!(v===false||v==='false'||v==='0');
const fields=(b,o={})=>({name:String(b.name??o.name??'').trim().slice(0,150),description:String(b.description??o.description??'').slice(0,600),price:Math.max(0,+(b.price??o.price)||0),unit:String(b.unit??o.unit??'unidade').slice(0,20),category:String(b.category??o.category??'Outros materiais').slice(0,40),stock:Math.max(0,parseInt(b.stock??o.stock)||0),active:b.active===undefined?(o.active??true):bool(b.active)});
async function putImg(f){const ext={'image/jpeg':'jpg','image/png':'png','image/webp':'webp'}[f.mimetype],n=crypto.randomBytes(12).toString('hex')+'.'+ext;
  const {error}=await sb.storage.from(BUCKET).upload(n,f.buffer,{contentType:f.mimetype});if(error)throw error;return sb.storage.from(BUCKET).getPublicUrl(n).data.publicUrl}
const rmImg=async u=>{if(u&&u.includes('/'+BUCKET+'/'))await sb.storage.from(BUCKET).remove([u.split('/'+BUCKET+'/').pop()]).catch(()=>{})};
app.post('/api/admin/products',auth,upload.single('image'),wrap(async(req,res)=>{const f=fields(req.body);if(!f.name)return res.status(400).json({error:'Nome obrigatório'});
  if(req.file)f.image=await putImg(req.file);const {data,error}=await sb.from('products').insert(f).select('id').single();if(error)throw error;res.json({id:data.id})}));
app.put('/api/admin/products/:id',auth,upload.single('image'),wrap(async(req,res)=>{const {data:o}=await sb.from('products').select('*').eq('id',req.params.id).maybeSingle();if(!o)return res.sendStatus(404);
  const f=fields(req.body,o);if(req.file){f.image=await putImg(req.file);await rmImg(o.image)}
  const {error}=await sb.from('products').update(f).eq('id',o.id);if(error)throw error;res.json({ok:true})}));
app.delete('/api/admin/products/:id',auth,wrap(async(req,res)=>{const {data:o}=await sb.from('products').select('image').eq('id',req.params.id).maybeSingle();if(o)await rmImg(o.image);await sb.from('products').delete().eq('id',req.params.id);res.json({ok:true})}));
app.get('/api/admin/users',auth,adminOnly,wrap(async(req,res)=>{const {data}=await sb.from('users').select('id,username,role').order('id');res.json(data)}));
app.post('/api/admin/users',auth,adminOnly,wrap(async(req,res)=>{const u=String(req.body.username||'').trim(),p=String(req.body.password||'');if(!u||p.length<6)return res.status(400).json({error:'Usuário e senha (mín. 6 caracteres)'});
  const {error}=await sb.from('users').insert({username:u,hash:bcrypt.hashSync(p,10),role:'staff'});if(error)return res.status(400).json({error:'Usuário já existe'});res.json({ok:true})}));
app.delete('/api/admin/users/:id',auth,adminOnly,wrap(async(req,res)=>{if(+req.params.id===req.user.id)return res.status(400).json({error:'Não é possível excluir a si mesmo'});await sb.from('users').delete().eq('id',req.params.id);res.json({ok:true})}));
app.post('/api/admin/password',auth,wrap(async(req,res)=>{const p=String(req.body.password||'');if(p.length<6)return res.status(400).json({error:'Mínimo 6 caracteres'});await sb.from('users').update({hash:bcrypt.hashSync(p,10)}).eq('id',req.user.id);res.json({ok:true})}));
app.use((e,req,res,next)=>res.status(400).json({error:e.message}));
module.exports=app;
