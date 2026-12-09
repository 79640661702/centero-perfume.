require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const required = ['DATABASE_URL', 'SESSION_SECRET', 'ADMIN_PASSWORD'];
for (const key of required) if (!process.env[key] || process.env[key].startsWith('replace-')) {
  console.error(`Missing required environment variable: ${key}`); process.exit(1);
}
if (process.env.SESSION_SECRET.length < 32 || process.env.ADMIN_PASSWORD.length < 12) {
  console.error('SESSION_SECRET must be at least 32 chars and ADMIN_PASSWORD at least 12 chars.'); process.exit(1);
}
const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : undefined,
  max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
const PORT = Number(process.env.PORT || 3000);
const publicDir = __dirname;
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '4mb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use(express.static(publicDir, { etag: true, maxAge: '1h' }));
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 100, standardHeaders: 'draft-7', legacyHeaders: false });
app.use('/api/', limiter);
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Слишком много попыток. Попробуйте позже.' } });
const cookieName = 'centero_admin';
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const safeEq = (a,b) => { const x=Buffer.from(String(a)); const y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); };
const passwordHash = crypto.scryptSync(process.env.ADMIN_PASSWORD, process.env.SESSION_SECRET, 64);
const clean = v => String(v ?? '').trim();
const validPhone = v => clean(v).replace(/\D/g,'').length >= 7 && clean(v).replace(/\D/g,'').length <= 15;
const allowedVolumes = new Set([1,6,10,20,30,50,100]);
const allowedScentTags = new Set(["Цитрусовый", "Древесный", "Цветочный", "Пряный", "Свежий", "Сладкий", "Восточный", "Фужерный", "Шипровый", "Кожаный", "Мускусный", "Амбровый", "Пудровый", "Фруктовый", "Ягодный", "Зелёный", "Морской", "Акватический", "Минеральный", "Травяной", "Бальзамический", "Смолистый", "Бальзамический древесный", "Удовый", "Сандаловый", "Кедровый", "Ветиверовый", "Пачулиевый", "Табачный", "Дымный", "Ладанно-смолистый", "Белоцветочный", "Розовый", "Жасминовый", "Ирисовый", "Фиалковый", "Лавандовый", "Ромашковый", "Гурманский", "Ванильный", "Карамельный", "Шоколадный", "Кофейный", "Медовый", "Ореховый", "Молочный", "Сливочный", "Кокосовый", "Миндальный", "Анисовый", "Корица", "Кардамоновый", "Перечный", "Имбирный", "Шафрановый", "Гвоздичный", "Мускатный", "Тёплый", "Холодный", "Искристый", "Сочный", "Терпкий", "Кисловатый", "Сухой", "Бархатистый", "Мягкий", "Чистый", "Мыльный", "Альдегидный", "Металлический", "Озоновый", "Воздушный", "Солнечный", "Тропический", "Экзотический", "Цветочно-фруктовый", "Цитрусово-древесный", "Древесно-пряный", "Восточно-пряный", "Амброво-ванильный", "Мускусно-пудровый", "Кожано-древесный", "Фруктово-сладкий", "Зелёно-травяной", "Морской свежий", "Бело-мускусный", "Смолисто-древесный", "Бархатно-пудровый", "Сухофруктовый", "Инжирный", "Персиковый", "Яблочный", "Грушевый", "Вишнёвый", "Цветочно-альдегидный", "Розово-древесный", "Цитрусово-ароматический", "Ароматический", "Классический", "Насыщенный"]);
const cleanScentTags = value => Array.isArray(value) ? [...new Set(value.map(clean).filter(tag => allowedScentTags.has(tag)))] : [];

async function init(){
  await pool.query(`CREATE SEQUENCE IF NOT EXISTS products_id_seq;
  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY DEFAULT nextval('products_id_seq'), name TEXT NOT NULL, category TEXT NOT NULL CHECK(category IN ('Мужские','Женские','Унисекс')),
    price NUMERIC(10,2) NOT NULL CHECK(price >= 0), note TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '', active BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
  ALTER TABLE products ADD COLUMN IF NOT EXISTS image TEXT NOT NULL DEFAULT '';
  ALTER TABLE products ADD COLUMN IF NOT EXISTS scent_tags TEXT[] NOT NULL DEFAULT '{}';
  ALTER TABLE products ALTER COLUMN id SET DEFAULT nextval('products_id_seq');
  CREATE TABLE IF NOT EXISTS orders (
    id BIGSERIAL PRIMARY KEY, order_code TEXT UNIQUE NOT NULL, customer_name TEXT NOT NULL, phone TEXT NOT NULL,
    delivery_method TEXT NOT NULL, address TEXT NOT NULL DEFAULT '', comment TEXT NOT NULL DEFAULT '',
    items JSONB NOT NULL, total NUMERIC(12,2) NOT NULL, status TEXT NOT NULL DEFAULT 'new',
    payment_status TEXT NOT NULL DEFAULT 'unpaid', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
  CREATE TABLE IF NOT EXISTS reviews (
    id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
    product TEXT NOT NULL DEFAULT '', body TEXT NOT NULL, approved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
  CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
  CREATE TABLE IF NOT EXISTS app_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);`);
  const seedState = await pool.query("SELECT value FROM app_meta WHERE key='catalog_seeded'");
  if (!seedState.rowCount) {
    const count = await pool.query('SELECT COUNT(*)::int AS n FROM products');
    if (count.rows[0].n === 0) {
      const seed = JSON.parse(fs.readFileSync(path.join(__dirname,'catalog.seed.json'),'utf8'));
      for (const p of seed) await pool.query('INSERT INTO products(id,name,category,price,note,active) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING',[p.id,p.name,p.category,p.price,p.note,p.active]);
    }
    await pool.query("INSERT INTO app_meta(key,value) VALUES('catalog_seeded','true') ON CONFLICT(key) DO NOTHING");
  }
  await pool.query("SELECT setval('products_id_seq', GREATEST((SELECT last_value FROM products_id_seq), COALESCE((SELECT MAX(id) FROM products),0)+1), false)");
}
function setSessionCookie(res, token){
  const secure = process.env.NODE_ENV === 'production';
  res.cookie(cookieName, token, { httpOnly:true, secure, sameSite:'lax', path:'/', maxAge: 8*60*60*1000 });
}
async function adminOnly(req,res,next){
  try {
    const token = req.cookies?.[cookieName] || req.headers.authorization?.replace(/^Bearer\s+/i,'');
    if (!token) return res.status(401).json({error:'Требуется вход администратора.'});
    const r = await pool.query('SELECT token_hash FROM admin_sessions WHERE token_hash=$1 AND expires_at>NOW()',[hash(token)]);
    if (!r.rowCount) return res.status(401).json({error:'Сессия истекла. Войдите снова.'});
    next();
  } catch(e){ next(e); }
}
// Tiny cookie parser; no third-party cookie dependency required.
app.use((req,res,next)=>{ req.cookies={}; for(const part of (req.headers.cookie||'').split(';')){const i=part.indexOf('=');if(i>0)req.cookies[part.slice(0,i).trim()]=decodeURIComponent(part.slice(i+1).trim());} next(); });
app.get('/api/health', async(req,res)=>{try{await pool.query('SELECT 1');res.json({ok:true,service:'CENTERO PERFUME API'});}catch(e){res.status(503).json({ok:false});}});
app.get('/api/products', async(req,res,next)=>{try{const r=await pool.query('SELECT id,name,category,price,note,image,scent_tags FROM products WHERE active=TRUE ORDER BY id');res.json(r.rows);}catch(e){next(e);}});
app.post('/api/orders', async(req,res,next)=>{
 try{
  const name=clean(req.body.name), phone=clean(req.body.phone), method=clean(req.body.deliveryMethod), address=clean(req.body.address), comment=clean(req.body.comment);
  const items=Array.isArray(req.body.items)?req.body.items:[];
  if(!name||name.length>80||!validPhone(phone)||!['Доставка курьером','Самовывоз'].includes(method)|| (method!=='Самовывоз'&&!address)||address.length>300||comment.length>1000||items.length<1||items.length>30) return res.status(400).json({error:'Проверьте имя, телефон, доставку и состав заказа.'});
  let total=0; const lines=[];
  for(const item of items){const id=Number(item.id),ml=Number(item.ml),qty=Number(item.qty);if(!Number.isInteger(id)||!allowedVolumes.has(ml)||!Number.isInteger(qty)||qty<1||qty>50) return res.status(400).json({error:'Некорректная позиция заказа.'});const p=await pool.query('SELECT id,name,category,price FROM products WHERE id=$1 AND active=TRUE',[id]);if(!p.rowCount)return res.status(400).json({error:'Один из товаров больше недоступен.'});const product=p.rows[0],subtotal=Number(product.price)*ml*qty;total+=subtotal;lines.push({id, name:product.name, category:product.category, price_per_ml:Number(product.price), ml, qty, subtotal});}
  const code='CP-'+crypto.randomBytes(4).toString('hex').toUpperCase();
  const r=await pool.query(`INSERT INTO orders(order_code,customer_name,phone,delivery_method,address,comment,items,total) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING order_code,created_at`,[code,name,phone,method,address,comment,JSON.stringify(lines),total]);
  res.status(201).json({ok:true,orderCode:r.rows[0].order_code,total,items:lines});
 }catch(e){next(e);}
});
app.get('/api/reviews', async(req,res,next)=>{try{const r=await pool.query('SELECT id,name,rating,product,body AS text,TO_CHAR(created_at,\'DD.MM.YYYY\') AS date FROM reviews WHERE approved=TRUE ORDER BY created_at DESC LIMIT 100');res.json(r.rows);}catch(e){next(e);}});
app.post('/api/reviews', async(req,res,next)=>{try{const name=clean(req.body.name),rating=Number(req.body.rating),product=clean(req.body.product),body=clean(req.body.text);if(!name||name.length>40||!Number.isInteger(rating)||rating<1||rating>5||product.length>80||body.length<5||body.length>600)return res.status(400).json({error:'Проверьте поля отзыва.'});await pool.query('INSERT INTO reviews(name,rating,product,body) VALUES($1,$2,$3,$4)',[name,rating,product,body]);res.status(201).json({ok:true,message:'Отзыв отправлен на модерацию.'});}catch(e){next(e);}});
app.post('/api/admin/login',loginLimiter,async(req,res,next)=>{try{const supplied=crypto.scryptSync(String(req.body.password||''),process.env.SESSION_SECRET,64);if(!safeEq(supplied,passwordHash))return res.status(401).json({error:'Неверный пароль.'});const token=crypto.randomBytes(32).toString('hex');await pool.query('INSERT INTO admin_sessions(token_hash,expires_at) VALUES($1,NOW()+INTERVAL \'8 hours\')',[hash(token)]);setSessionCookie(res,token);res.json({ok:true});}catch(e){next(e);}});
app.post('/api/admin/logout',adminOnly,async(req,res,next)=>{try{const token=req.cookies[cookieName];if(token)await pool.query('DELETE FROM admin_sessions WHERE token_hash=$1',[hash(token)]);res.clearCookie(cookieName,{path:'/'});res.json({ok:true});}catch(e){next(e);}});
app.get('/api/admin/summary',adminOnly,async(req,res,next)=>{try{const [orders,products,reviews,revenue]=await Promise.all([pool.query("SELECT COUNT(*)::int AS total,COUNT(*) FILTER(WHERE status='new')::int AS new FROM orders"),pool.query('SELECT COUNT(*)::int AS total FROM products'),pool.query('SELECT COUNT(*)::int AS pending FROM reviews WHERE approved=FALSE'),pool.query("SELECT COALESCE(SUM(total),0)::numeric(14,2) AS total FROM orders WHERE payment_status='paid' AND status <> 'cancelled'")]);res.json({orders:orders.rows[0],products:products.rows[0],reviews:reviews.rows[0],revenue:revenue.rows[0].total});}catch(e){next(e);}});
app.get('/api/admin/orders',adminOnly,async(req,res,next)=>{try{const r=await pool.query('SELECT id,order_code,customer_name,phone,delivery_method,address,comment,items,total,status,payment_status,created_at FROM orders ORDER BY created_at DESC LIMIT 300');res.json(r.rows);}catch(e){next(e);}});
app.patch('/api/admin/orders/:id',adminOnly,async(req,res,next)=>{try{const status=clean(req.body.status),payment=clean(req.body.payment_status);if(!['new','confirmed','processing','shipped','completed','cancelled'].includes(status)||!['unpaid','paid','refunded'].includes(payment))return res.status(400).json({error:'Недопустимый статус.'});await pool.query('UPDATE orders SET status=$1,payment_status=$2 WHERE id=$3',[status,payment,Number(req.params.id)]);res.json({ok:true});}catch(e){next(e);}});
app.delete('/api/admin/orders/:id',adminOnly,async(req,res,next)=>{try{const id=Number(req.params.id);if(!Number.isInteger(id)||id<1)return res.status(400).json({error:'Некорректный номер заказа.'});const r=await pool.query('DELETE FROM orders WHERE id=$1 RETURNING id',[id]);if(!r.rowCount)return res.status(404).json({error:'Заказ не найден.'});res.json({ok:true});}catch(e){next(e);}});
app.get('/api/admin/products',adminOnly,async(req,res,next)=>{try{const r=await pool.query('SELECT * FROM products ORDER BY id');res.json(r.rows);}catch(e){next(e);}});
app.post('/api/admin/products',adminOnly,async(req,res,next)=>{try{
  const name=clean(req.body.name),category=clean(req.body.category),price=Number(req.body.price),note=clean(req.body.note),image=clean(req.body.image),scentTags=cleanScentTags(req.body.scent_tags);
  const validImage=/^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(image);
  if(!name||name.length>120||!['Мужские','Женские','Унисекс'].includes(category)||!Number.isFinite(price)||price<0||price>1000000||note.length>300||!validImage||image.length>2500000) return res.status(400).json({error:'Проверьте данные товара и фотографию (обязательно, до 2,5 МБ после сжатия).'});
  const r=await pool.query('INSERT INTO products(name,category,price,note,image,scent_tags,active) VALUES($1,$2,$3,$4,$5,$6,TRUE) RETURNING id',[name,category,price,note,image,scentTags]);
  res.status(201).json({ok:true,id:r.rows[0].id});
}catch(e){next(e);}});
app.put('/api/admin/products/:id',adminOnly,async(req,res,next)=>{try{const id=Number(req.params.id),name=clean(req.body.name),category=clean(req.body.category),price=Number(req.body.price),note=clean(req.body.note),active=Boolean(req.body.active),scentTags=cleanScentTags(req.body.scent_tags);if(!Number.isInteger(id)||!name||name.length>120||!['Мужские','Женские','Унисекс'].includes(category)||!Number.isFinite(price)||price<0||price>1000000||note.length>300)return res.status(400).json({error:'Проверьте данные товара.'});const r=await pool.query('UPDATE products SET name=$1,category=$2,price=$3,note=$4,active=$5,scent_tags=$6,updated_at=NOW() WHERE id=$7',[name,category,price,note,active,scentTags,id]);if(!r.rowCount)return res.status(404).json({error:'Товар не найден.'});res.json({ok:true});}catch(e){next(e);}});
app.patch('/api/admin/products/:id/visibility',adminOnly,async(req,res,next)=>{try{const id=Number(req.params.id);if(!Number.isInteger(id)||id<1||typeof req.body.active!=='boolean')return res.status(400).json({error:'Некорректное состояние товара.'});const r=await pool.query('UPDATE products SET active=$1,updated_at=NOW() WHERE id=$2 RETURNING id,active',[req.body.active,id]);if(!r.rowCount)return res.status(404).json({error:'Товар не найден.'});res.json({ok:true,...r.rows[0]});}catch(e){next(e);}});
app.delete('/api/admin/products/:id',adminOnly,async(req,res,next)=>{try{const id=Number(req.params.id);if(!Number.isInteger(id)||id<1)return res.status(400).json({error:'Некорректный номер товара.'});const r=await pool.query('DELETE FROM products WHERE id=$1 RETURNING id',[id]);if(!r.rowCount)return res.status(404).json({error:'Товар не найден.'});res.json({ok:true});}catch(e){next(e);}});
app.get('/api/admin/reviews',adminOnly,async(req,res,next)=>{try{const r=await pool.query('SELECT * FROM reviews ORDER BY created_at DESC LIMIT 300');res.json(r.rows);}catch(e){next(e);}});
app.patch('/api/admin/reviews/:id',adminOnly,async(req,res,next)=>{try{const approve=Boolean(req.body.approved);await pool.query('UPDATE reviews SET approved=$1 WHERE id=$2',[approve,Number(req.params.id)]);res.json({ok:true});}catch(e){next(e);}});
app.delete('/api/admin/reviews/:id',adminOnly,async(req,res,next)=>{try{await pool.query('DELETE FROM reviews WHERE id=$1',[Number(req.params.id)]);res.json({ok:true});}catch(e){next(e);}});
app.get('/admin', (req,res)=>res.sendFile(path.join(publicDir,'admin.html')));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Внутренняя ошибка сервера.'});});
init().then(()=>app.listen(PORT,()=>console.log(`CENTERO PERFUME listening on ${PORT}`))).catch(e=>{console.error('Database initialization failed:',e);process.exit(1);});
