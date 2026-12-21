const express = require('express');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { query, pool } = require('./db');
const { signToken, authRequired } = require('./auth');
const router = express.Router();
const uploadDir = path.resolve(process.env.UPLOAD_DIR || 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
const maxBytes = (Number(process.env.MAX_FILE_SIZE_MB) || 15) * 1024 * 1024;
const storage = multer.diskStorage({ destination: uploadDir, filename: (req, file, cb) => cb(null, `${Date.now()}-${require('crypto').randomUUID()}${path.extname(file.originalname).slice(0, 12)}`) });
const upload = multer({ storage, limits: { fileSize: maxBytes } });
const publicUser = u => ({ id: u.id, username: u.username, display_name: u.display_name, avatar_url: u.avatar_url, last_seen_at: u.last_seen_at });

router.post('/auth/register', async (req, res, next) => {
  try {
    const { username, display_name, email, password } = req.body;
    if (!/^[a-zA-Z0-9_]{3,40}$/.test(username || '') || !display_name || !/^\S+@\S+\.\S+$/.test(email || '') || (password || '').length < 8)
      return res.status(400).json({ error: 'Username (3-40 chars), display name, valid email and password (min 8 chars) are required' });
    const hash = await bcrypt.hash(password, 12);
    const r = await query('INSERT INTO users(username,display_name,email,password_hash) VALUES($1,$2,$3,$4) RETURNING id,username,display_name,email,avatar_url,last_seen_at', [username, display_name, email.toLowerCase(), hash]);
    res.status(201).json({ user: r.rows[0], token: signToken(r.rows[0]) });
  } catch (e) { if (e.code === '23505') return res.status(409).json({ error: 'Username or email already exists' }); next(e); }
});
router.post('/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const r = await query('SELECT * FROM users WHERE email=$1', [(email || '').toLowerCase()]);
    if (!r.rowCount || !(await bcrypt.compare(password || '', r.rows[0].password_hash))) return res.status(401).json({ error: 'Email or password is incorrect' });
    const u = r.rows[0]; await query('UPDATE users SET last_seen_at=NOW() WHERE id=$1', [u.id]);
    res.json({ user: publicUser(u), token: signToken(u) });
  } catch (e) { next(e); }
});
router.get('/me', authRequired, async (req, res, next) => { try { const r = await query('SELECT id,username,display_name,email,avatar_url,last_seen_at FROM users WHERE id=$1', [req.auth.sub]); res.json({ user: r.rows[0] }); } catch(e){next(e);} });
router.get('/users', authRequired, async (req, res, next) => {
  try { const term = `%${(req.query.q || '').trim()}%`; const r = await query('SELECT id,username,display_name,avatar_url,last_seen_at FROM users WHERE id<>$1 AND (username ILIKE $2 OR display_name ILIKE $2) ORDER BY display_name LIMIT 30', [req.auth.sub, term]); res.json({ users: r.rows }); } catch(e){next(e);} 
});
router.post('/conversations/direct', authRequired, async (req, res, next) => {
  const client = await pool.connect();
  try {
    const other = Number(req.body.user_id), me = Number(req.auth.sub);
    if (!Number.isInteger(other) || other === me) return res.status(400).json({error:'Valid user_id required'});
    await client.query('BEGIN');
    const found = await client.query(`SELECT c.id FROM conversations c JOIN conversation_members a ON a.conversation_id=c.id AND a.user_id=$1 JOIN conversation_members b ON b.conversation_id=c.id AND b.user_id=$2 WHERE c.type='direct' LIMIT 1`, [me, other]);
    let id;
    if (found.rowCount) id = found.rows[0].id;
    else {
      const exists = await client.query('SELECT id FROM users WHERE id=$1', [other]); if (!exists.rowCount) { await client.query('ROLLBACK'); return res.status(404).json({error:'User not found'}); }
      const c = await client.query("INSERT INTO conversations(type,created_by) VALUES('direct',$1) RETURNING id", [me]); id = c.rows[0].id;
      await client.query('INSERT INTO conversation_members(conversation_id,user_id) VALUES($1,$2),($1,$3)', [id,me,other]);
    }
    await client.query('COMMIT'); res.status(200).json({conversation_id:id});
  } catch(e){await client.query('ROLLBACK');next(e);} finally{client.release();}
});
router.post('/conversations/group', authRequired, async (req, res, next) => {
  const client = await pool.connect();
  try {
    const title = (req.body.title || '').trim(), ids = [...new Set([Number(req.auth.sub), ...(req.body.member_ids || []).map(Number)])];
    if (!title || title.length > 120 || ids.some(x => !Number.isInteger(x) || x <= 0) || ids.length < 2) return res.status(400).json({error:'Group title and at least one other valid member are required'});
    await client.query('BEGIN'); const c = await client.query("INSERT INTO conversations(type,title,created_by) VALUES('group',$1,$2) RETURNING id", [title,req.auth.sub]);
    for (const id of ids) await client.query('INSERT INTO conversation_members(conversation_id,user_id) SELECT $1,id FROM users WHERE id=$2 ON CONFLICT DO NOTHING', [c.rows[0].id,id]);
    const count = await client.query('SELECT COUNT(*) FROM conversation_members WHERE conversation_id=$1',[c.rows[0].id]);
    if (Number(count.rows[0].count) !== ids.length) throw Object.assign(new Error('One or more users not found'),{status:400});
    await client.query('COMMIT'); res.status(201).json({conversation_id:c.rows[0].id});
  } catch(e){await client.query('ROLLBACK');next(e);} finally{client.release();}
});
router.get('/conversations', authRequired, async (req,res,next)=>{
  try {
    const r = await query(`SELECT c.id,c.type,c.title,c.created_at,
      (SELECT json_agg(json_build_object('id',u.id,'username',u.username,'display_name',u.display_name,'avatar_url',u.avatar_url,'last_seen_at',u.last_seen_at)) FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=c.id AND u.id<>$1) AS members,
      (SELECT json_build_object('id',m.id,'body',m.body,'attachment_name',m.attachment_name,'sender_id',m.sender_id,'created_at',m.created_at) FROM messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message,
      (SELECT COUNT(*) FROM messages m WHERE m.conversation_id=c.id AND m.sender_id<>$1 AND NOT EXISTS(SELECT 1 FROM message_reads mr WHERE mr.message_id=m.id AND mr.user_id=$1)) AS unread_count
      FROM conversations c JOIN conversation_members mine ON mine.conversation_id=c.id AND mine.user_id=$1 ORDER BY COALESCE((SELECT MAX(created_at) FROM messages WHERE conversation_id=c.id),c.created_at) DESC`,[req.auth.sub]);
    res.json({conversations:r.rows});
  }catch(e){next(e);}
});
router.get('/conversations/:id/messages', authRequired, async(req,res,next)=>{
  try { const id=Number(req.params.id), limit=Math.min(Number(req.query.limit)||50,100), before=req.query.before||null;
    const member=await query('SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND user_id=$2',[id,req.auth.sub]); if(!member.rowCount)return res.status(403).json({error:'Not a conversation member'});
    const r=await query(`SELECT m.id,m.conversation_id,m.sender_id,m.body,m.attachment_url,m.attachment_name,m.attachment_mime,m.created_at,u.display_name AS sender_name,
      EXISTS(SELECT 1 FROM message_reads mr WHERE mr.message_id=m.id AND mr.user_id<>m.sender_id) AS is_read
      FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=$1 AND ($2::timestamptz IS NULL OR m.created_at<$2) ORDER BY m.created_at DESC LIMIT $3`,[id,before,limit]);
    res.json({messages:r.rows.reverse()});
  }catch(e){next(e);}
});
router.post('/upload', authRequired, upload.single('file'), async(req,res,next)=>{
  try { if(!req.file)return res.status(400).json({error:'File is required'}); res.status(201).json({attachment_url:`/uploads/${req.file.filename}`,attachment_name:req.file.originalname,attachment_mime:req.file.mimetype,size:req.file.size}); }
  catch(e){next(e);}
});
module.exports=router;
