const { onRequest } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const { initializeApp } = require('firebase-admin/app');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const crypto = require('node:crypto');

initializeApp();
const db = getFirestore();
const BOT_TOKEN = defineSecret('TELEGRAM_BOT_TOKEN');
const OWNER_ID = '8924199246';

function verifyTelegramInitData(initData, token) {
  if (!initData || typeof initData !== 'string' || initData.length > 10000) throw new Error('Missing Telegram initData');
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) throw new Error('Invalid Telegram signature');
  params.delete('hash');
  params.delete('signature');
  const check = [...params.entries()].sort(([a],[b]) => a.localeCompare(b)).map(([k,v]) => `${k}=${v}`).join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(token).digest();
  const calculated = crypto.createHmac('sha256', secret).update(check).digest('hex');
  const a = Buffer.from(calculated, 'hex');
  const b = Buffer.from(hash, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new Error('Telegram signature mismatch');
  const authDate = Number(params.get('auth_date'));
  if (!authDate || Math.abs(Date.now()/1000 - authDate) > 86400) throw new Error('Telegram session expired');
  const rawUser = params.get('user');
  if (!rawUser) throw new Error('Telegram user missing');
  const user = JSON.parse(rawUser);
  if (!user.id) throw new Error('Telegram user ID missing');
  return user;
}

function send(res, status, data) { res.status(status).set('Cache-Control','no-store').json(data); }
function cleanString(v, max=120) { return String(v ?? '').trim().slice(0,max); }

exports.api = onRequest({ region: 'europe-west1', secrets: [BOT_TOKEN], cors: true, maxInstances: 10 }, async (req, res) => {
  if (req.method === 'OPTIONS') return res.status(204).send('');
  if (req.method !== 'POST') return send(res,405,{error:'POST required'});
  try {
    const body = req.body || {};
    const user = verifyTelegramInitData(body.initData, BOT_TOKEN.value());
    const uid = String(user.id);
    const isOwner = uid === OWNER_ID;
    const action = cleanString(body.action,50);
    const userRef = db.collection('users').doc(uid);
    const userSnap = await userRef.get();
    if (!userSnap.exists) await userRef.set({ telegramId: uid, username: user.username || null, firstName: user.first_name || null, balance: 0, banned: false, createdAt: FieldValue.serverTimestamp() });
    const freshUser = (await userRef.get()).data();
    if (freshUser.banned && !isOwner) return send(res,403,{error:'Account restricted'});

    if (action === 'bootstrap') {
      const gifts = await db.collection('gifts').where('active','==',true).limit(100).get();
      const requests = isOwner ? await db.collection('requests').where('status','==','Pending').limit(100).get() : null;
      return send(res,200,{ok:true,user:{telegramId:uid,username:freshUser.username,balance:Number(freshUser.balance||0)},isOwner, gifts:gifts.docs.map(d=>({id:d.id,...d.data()})),requests:requests?requests.docs.map(d=>({id:d.id,...d.data()})):[]});
    }

    if (action === 'createWithdrawal') {
      const amount = Number(body.amount);
      const wallet = cleanString(body.wallet,150);
      if (!Number.isFinite(amount) || amount <= 0 || !wallet) return send(res,400,{error:'Valid amount and TON wallet are required'});
      if (amount > Number(freshUser.balance||0)) return send(res,400,{error:'Insufficient balance'});
      const ref = await db.collection('requests').add({type:'TON Withdrawal',userId:uid,wallet,amount,status:'Pending',createdAt:FieldValue.serverTimestamp()});
      return send(res,200,{ok:true,requestId:ref.id,message:'Withdrawal request submitted for owner review'});
    }

    if (!isOwner) return send(res,403,{error:'Owner access required'});

    if (action === 'adminCreateGift') {
      const gift = body.gift || {};
      const name = cleanString(gift.name,80), model = cleanString(gift.model,80), background = cleanString(gift.background,60), symbol = cleanString(gift.symbol,30), tag = cleanString(gift.tag,40);
      const price = Number(gift.basePrice);
      const imageUrl = cleanString(gift.imageUrl,1000);
      if (!name || !model || !background || !symbol || !tag || !Number.isFinite(price) || price < 0 || !/^https:\/\//i.test(imageUrl)) return send(res,400,{error:'Gift details and a hosted HTTPS image URL are required'});
      const ref = await db.collection('gifts').add({name,model,background,symbol,tag,basePrice:price,imageUrl,active:true,createdBy:uid,createdAt:FieldValue.serverTimestamp()});
      return send(res,200,{ok:true,giftId:ref.id});
    }

    if (action === 'adminSendGiftRequest') {
      const recipient = cleanString(body.recipient,100);
      const gift = body.gift || {};
      if (!recipient || !cleanString(gift.name,80)) return send(res,400,{error:'Recipient and gift name are required'});
      const ref = await db.collection('requests').add({type:'Admin gift delivery',recipient,gift:{name:cleanString(gift.name,80),model:cleanString(gift.model,80),background:cleanString(gift.background,60),symbol:cleanString(gift.symbol,30),tag:cleanString(gift.tag,40),basePrice:Number(gift.basePrice||0),imageUrl:cleanString(gift.imageUrl,1000)},status:'Pending',createdBy:uid,createdAt:FieldValue.serverTimestamp(),note:'Requires manual/official delivery workflow; not sent automatically.'});
      return send(res,200,{ok:true,requestId:ref.id});
    }

    if (action === 'adminReviewRequest') {
      const id = cleanString(body.requestId,150), status = body.status;
      if (!id || !['Approved','Rejected'].includes(status)) return send(res,400,{error:'Invalid review'});
      const ref = db.collection('requests').doc(id);
      await db.runTransaction(async tx => {
        const snap = await tx.get(ref);
        if (!snap.exists || snap.data().status !== 'Pending') throw new Error('Request is no longer pending');
        tx.update(ref,{status,reviewedBy:uid,reviewedAt:FieldValue.serverTimestamp()});
      });
      return send(res,200,{ok:true});
    }

    if (action === 'adminSetBalance') {
      const target = cleanString(body.userId,30), balance = Number(body.balance);
      if (!/^\d+$/.test(target) || !Number.isFinite(balance) || balance < 0) return send(res,400,{error:'Invalid user or balance'});
      await db.collection('users').doc(target).set({telegramId:target,balance,updatedAt:FieldValue.serverTimestamp()},{merge:true});
      await db.collection('transactions').add({type:'Admin balance adjustment',userId:target,balance,adminId:uid,createdAt:FieldValue.serverTimestamp()});
      return send(res,200,{ok:true});
    }

    if (action === 'adminBanUser') {
      const target = cleanString(body.userId,30);
      if (!/^\d+$/.test(target) || target === OWNER_ID) return send(res,400,{error:'Invalid target'});
      await db.collection('users').doc(target).set({telegramId:target,banned:true,updatedAt:FieldValue.serverTimestamp()},{merge:true});
      return send(res,200,{ok:true});
    }
    return send(res,400,{error:'Unknown action'});
  } catch (e) {
    console.error('MNTL API error:', e.message);
    return send(res,401,{error:e.message || 'Unauthorized'});
  }
});
