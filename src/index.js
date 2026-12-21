require('dotenv').config();
if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is required. Copy .env.example to .env and configure it.');
const http = require('http');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');

const crypto = require('crypto');

const {
    Server
} = require('socket.io');
const {
    query
} = require('./db');
const {
    socketAuth
} = require('./auth');
const routes = require('./routes');
const app = express();
const server = http.createServer(app);
const allowed = (process.env.CORS_ORIGIN || '*').split(',').map(x => x.trim());
app.use(helmet({
    crossOriginResourcePolicy: {
        policy: 'cross-origin'
    }
}));
app.use(cors({
    origin: allowed.includes('*') ? '*' : allowed,
    credentials: false
}));
app.use(express.json({
    limit: '1mb'
}));
app.use('/uploads', express.static(path.resolve(process.env.UPLOAD_DIR || 'uploads')));
app.use('/api', routes);
app.get('/health', (req, res) => res.json({
    status: 'ok',
    service: 'node-chat-server'
}));
app.use((err, req, res, next) => {
    console.error(err);
    if (err.code === 'LIMIT_FILE_SIZE') return res.status(413).json({
        error: 'File is too large'
    });
    res.status(err.status || 500).json({
        error: err.status ? err.message : 'Internal server error'
    });
});
const io = new Server(server, {
    cors: {
        origin: allowed.includes('*') ? '*' : allowed
    },
    maxHttpBufferSize: 1e6
});
io.use(socketAuth);

const online = new Map();
const activeCalls = new Map();
const activeCallByUser = new Map();


io.on('connection', socket => {
    const userId = String(socket.user.id);
    if (!online.has(userId)) online.set(userId, new Set());
    online.get(userId).add(socket.id);
    socket.join(`user:${userId}`);
    io.emit('presence', {
        user_id: Number(userId),
        online: true
    });
    socket.on('join_conversation', async ({
        conversation_id
    } = {}) => {
        try {
            const r = await query('SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND user_id=$2', [conversation_id, userId]);
            if (r.rowCount) socket.join(`conversation:${conversation_id}`);
        } catch (e) {
            console.error(e);
        }
    });
    socket.on('send_message', async (data = {}, ack = () => {}) => {
        try {
            const cid = Number(data.conversation_id),
                body = (data.body || '').trim(),
                att = data.attachment || null;
            if (!Number.isInteger(cid) || (!body && !att)) return ack({
                error: 'Message or attachment required'
            });
            const member = await query('SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND user_id=$2', [cid, userId]);
            if (!member.rowCount) return ack({
                error: 'Not a conversation member'
            });
            const r = await query(`INSERT INTO messages(conversation_id,sender_id,body,attachment_url,attachment_name,attachment_mime) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,conversation_id,sender_id,body,attachment_url,attachment_name,attachment_mime,created_at`, [cid, userId, body || null, att?.attachment_url || null, att?.attachment_name || null, att?.attachment_mime || null]);
            const message = {
                ...r.rows[0],
                sender_name: socket.user.display_name
            };
            io.to(`conversation:${cid}`).emit('new_message', message);
            ack({
                message
            });
        } catch (e) {
            console.error(e);
            ack({
                error: 'Could not send message'
            });
        }
    });
    socket.on('mark_read', async ({
        conversation_id
    } = {}) => {
        try {
            const member = await query('SELECT 1 FROM conversation_members WHERE conversation_id=$1 AND user_id=$2', [conversation_id, userId]);
            if (!member.rowCount) return;
            await query(`INSERT INTO message_reads(message_id,user_id) SELECT id,$2 FROM messages WHERE conversation_id=$1 AND sender_id<>$2 ON CONFLICT DO NOTHING`, [conversation_id, userId]);
            io.to(`conversation:${conversation_id}`).emit('read_receipt', {
                conversation_id,
                user_id: Number(userId),
                read_at: new Date().toISOString()
            });
        } catch (e) {
            console.error(e);
        }
    });
    socket.on('disconnect', async () => {
	    const set = online.get(userId);

	    if (set) {
		set.delete(socket.id);

		if (!set.size) {
		    online.delete(userId);

		    // Akhiri panggilan jika user benar-benar offline.
		    const callId = activeCallByUser.get(userId);

		    if (callId) {
		        finishCall(callId, 'disconnected');
		    }

		    await query(
		        'UPDATE users SET last_seen_at=NOW() WHERE id=$1',
		        [userId]
		    ).catch(() => {});

		    io.emit('presence', {
		        user_id: Number(userId),
		        online: false,
		        last_seen_at: new Date().toISOString()
		    });
		}
	    }
	});
    
    // Memulai panggilan
    socket.on('call:offer', async (data = {}, ack = () => {}) => {
    try {
        const conversationId = Number(data.conversation_id);
        const receiverId = String(data.to_user_id || '');
        const offer = data.offer;
        
        if (!online.has(receiverId)) {
	    return ack({
		error: 'User is offline'
	    });
	}

        if (!Number.isInteger(conversationId) ||
            !receiverId ||
            receiverId === userId ||
            !offer?.type ||
            !offer?.sdp) {
            return ack({ error: 'Invalid call request' });
        }

        // Pastikan caller dan receiver anggota conversation.
        const members = await query(
            `SELECT user_id
             FROM conversation_members
             WHERE conversation_id = $1`,
            [conversationId]
        );

        const memberIds = members.rows.map(row => String(row.user_id));

        if (memberIds.length !== 2 ||
            !memberIds.includes(userId) ||
            !memberIds.includes(receiverId)) {
            return ack({ error: 'Invalid direct conversation' });
        }

        // Cegah panggilan ketika salah satu user sedang sibuk.
        if (activeCallByUser.has(userId) ||
            activeCallByUser.has(receiverId)) {
            return ack({ error: 'User is busy' });
        }

        const callId = crypto.randomUUID();

        const call = {
            callId,
            conversationId,
            callerId: userId,
            receiverId,
            status: 'ringing',
            createdAt: Date.now()
        };

        activeCalls.set(callId, call);
        activeCallByUser.set(userId, callId);
        activeCallByUser.set(receiverId, callId);

        emitToUser(receiverId, 'call:incoming', {
            call_id: callId,
            conversation_id: conversationId,
            caller_id: Number(userId),
            caller_name: socket.user.display_name,
            offer
        });

        ack({
            success: true,
            call_id: callId
        });

    } catch (e) {
        console.error('call:offer error:', e);
        ack({ error: 'Could not start call' });
    }
});

// Penerima menerima panggilan
socket.on('call:answer', (data = {}, ack = () => {}) => {
    const call = activeCalls.get(data.call_id);

    if (!call || call.receiverId !== userId ||
        call.status !== 'ringing') {
        return ack({ error: 'Call not found or invalid state' });
    }

    if (!data.answer?.type || !data.answer?.sdp) {
        return ack({ error: 'Invalid answer' });
    }

    call.status = 'connected';

    emitToUser(call.callerId, 'call:accepted', {
        call_id: call.callId,
        answer: data.answer
    });

    ack({ success: true });
});

// Pertukaran ICE Candidate
socket.on('call:ice-candidate', (data = {}) => {
    const call = activeCalls.get(data.call_id);
    if (!call) return;

    const targetId = getOtherParticipant(call, userId);
    if (!targetId || !data.candidate) return;

    emitToUser(targetId, 'call:ice-candidate', {
        call_id: call.callId,
        candidate: data.candidate
    });
});

// Panggilan ditolak
socket.on('call:reject', (data = {}) => {
    const call = activeCalls.get(data.call_id);

    if (!call || call.receiverId !== userId) return;

    finishCall(call.callId, 'rejected');
});

// Panggilan diakhiri
socket.on('call:end', (data = {}) => {
    const call = activeCalls.get(data.call_id);

    if (!call || !getOtherParticipant(call, userId)) return;

    finishCall(call.callId, 'ended');
});
    
});

function emitToUser(userId, event, data) {
    io.to(`user:${userId}`).emit(event, data);
}

function getOtherParticipant(call, userId) {
    if (call.callerId === userId) return call.receiverId;
    if (call.receiverId === userId) return call.callerId;
    return null;
}

function finishCall(callId, reason = 'ended') {
    const call = activeCalls.get(callId);
    if (!call) return;

    activeCalls.delete(callId);

    // Hanya hapus mapping milik call ini.
    if (activeCallByUser.get(call.callerId) === callId) {
        activeCallByUser.delete(call.callerId);
    }

    if (activeCallByUser.get(call.receiverId) === callId) {
        activeCallByUser.delete(call.receiverId);
    }

    const payload = {
        call_id: callId,
        reason
    };

    emitToUser(call.callerId, 'call:ended', payload);
    emitToUser(call.receiverId, 'call:ended', payload);
}


const port = Number(process.env.PORT) || 3000;
server.listen(port, '0.0.0.0', () => console.log(`Chat server listening on :${port}`));
