const express = require('express');
const crypto  = require('crypto');
const path    = require('path');
const {
  Client, GatewayIntentBits, ChannelType,
  ActionRowBuilder, ButtonBuilder, ButtonStyle, EmbedBuilder,
} = require('discord.js');
const { Pool } = require('pg');

// ---------- Database ----------
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

async function dbInit() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      username    TEXT PRIMARY KEY,
      salt        TEXT NOT NULL,
      hash        TEXT NOT NULL,
      token       TEXT NOT NULL DEFAULT '',
      rules       JSONB NOT NULL DEFAULT '{}',
      welcome     JSONB NOT NULL DEFAULT '{}',
      settings    JSONB NOT NULL DEFAULT '{}'
    )
  `);
  // Migration for existing installs
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS settings JSONB NOT NULL DEFAULT '{}'`);
}

// ---------- Encryption (AES-256-GCM) ----------
let KEY;
if (process.env.SECRET_KEY) {
  KEY = crypto.createHash('sha256').update(process.env.SECRET_KEY).digest();
} else {
  KEY = crypto.randomBytes(32);
  console.warn('WARNING: No SECRET_KEY set. Using random key — tokens will be lost on restart!');
}

const encrypt = (text) => {
  const iv   = crypto.randomBytes(12);
  const c    = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
};
const decrypt = (s) => {
  const [iv, tag, data] = s.split('.').map((x) => Buffer.from(x, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]).toString('utf8');
};

// ---------- User DB helpers ----------
const getUser = async (username) => {
  const r = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
  return r.rows[0] || null;
};

const saveUser = async (u) => {
  u.settings = u.settings || {};
  await pool.query(`
    INSERT INTO users (username, salt, hash, token, rules, welcome, settings)
    VALUES ($1,$2,$3,$4,$5,$6,$7)
    ON CONFLICT (username) DO UPDATE
      SET salt=$2, hash=$3, token=$4, rules=$5, welcome=$6, settings=$7
  `, [u.username, u.salt, u.hash, u.token,
      JSON.stringify(u.rules || {}), JSON.stringify(u.welcome || {}), JSON.stringify(u.settings)]);
};

const userExists = async (username) => {
  const r = await pool.query('SELECT 1 FROM users WHERE username=$1', [username]);
  return r.rowCount > 0;
};

// ---------- Config ----------
const INVITE_CODE = process.env.INVITE_CODE || '';
const scrypt      = (pw, salt) => new Promise((res, rej) =>
  crypto.scrypt(pw, salt, 64, (e, k) => (e ? rej(e) : res(k)))
);
const DUMMY_SALT  = crypto.randomBytes(16);

// ---------- Embed / button builders ----------
const toIntColor = (c) => {
  const m = /^#?([0-9a-f]{6})$/i.exec(String(c || '').trim());
  return m ? parseInt(m[1], 16) : 0x5865f2;
};

const isValidUrl = (s) => { try { const u = new URL(s); return u.protocol === 'https:' || u.protocol === 'http:'; } catch { return false; } };

const buildEmbed = (cfg) => {
  const e = new EmbedBuilder().setColor(toIntColor(cfg && cfg.color));
  if (cfg && cfg.title)       e.setTitle(String(cfg.title).slice(0, 256));
  if (cfg && cfg.description) e.setDescription(String(cfg.description).slice(0, 4000));
  if (cfg && cfg.footer)      e.setFooter({ text: String(cfg.footer).slice(0, 2048) });
  if (cfg && cfg.image && isValidUrl(cfg.image)) e.setImage(cfg.image);
  if (cfg && cfg.thumbnail && isValidUrl(cfg.thumbnail)) e.setThumbnail(cfg.thumbnail);
  e.setTimestamp();
  return e;
};

const fillPlaceholders = (s, member) =>
  String(s || '')
    .replaceAll('{user}', `<@${member.id}>`)
    .replaceAll('{username}', member.user ? member.user.username : '')
    .replaceAll('{server}', member.guild ? member.guild.name : '');

const textChannelOf = (guild, channelId) => {
  const ch = guild.channels.cache.get(channelId);
  if (!ch || !ch.isTextBased()) throw new Error('Pumili ng text channel.');
  return ch;
};

const STYLE_MAP = {
  primary:   ButtonStyle.Primary,
  secondary: ButtonStyle.Secondary,
  success:   ButtonStyle.Success,
  danger:    ButtonStyle.Danger,
};
const styleOf = (s) => STYLE_MAP[String(s || '').toLowerCase()] || ButtonStyle.Primary;

// Chunk a list of buttons into rows of 5
const rowsOf = (buttons) => {
  const rows = [];
  for (let i = 0; i < Math.min(buttons.length, 25); i += 5) {
    rows.push(new ActionRowBuilder().addComponents(buttons.slice(i, i + 5)));
  }
  return rows;
};

// ---------- In-memory runtime state ----------
const bots        = new Map(); // username -> { client, status, lastError }
const openTickets = new Map(); // `${username}:${guildId}` -> Set(threadId)
const giveaways   = new Map(); // `${username}:${giveawayId}` -> giveaway record
let   gwCounter   = 0;

const botOf = (u) => {
  if (!bots.has(u)) bots.set(u, { client: null, status: 'offline', lastError: '' });
  return bots.get(u);
};

async function stopBot(u) {
  const b = botOf(u);
  if (b.client) { b.client.destroy(); b.client = null; }
  b.status = 'offline';
}

// ---------- Interaction handler (buttons) ----------
async function onInteraction(u, interaction) {
  if (!interaction.isButton() || !interaction.guild) return;
  const id = interaction.customId;
  const dbUser = await getUser(u);
  const gSettings = (dbUser && dbUser.settings && dbUser.settings[interaction.guild.id]) || {};

  // --- Verification: give role ---
  if (id.startsWith('vrf:')) {
    const roleId = id.split(':')[2];
    const member = interaction.member;
    const role = interaction.guild.roles.cache.get(roleId);
    if (!role) throw new Error('Hindi nahanap ang role (baka nabura).');
    if (!member.roles.cache.has(roleId)) await member.roles.add(roleId, 'Verification via panel');
    await interaction.reply({ content: '✅ Beripikado ka na! Nakuha mo na ang role.', ephemeral: true });
    return;
  }

  // --- Ticket: open a private thread ---
  if (id.startsWith('tkt:')) {
    const key = `${u}:${interaction.guild.id}`;
    if (!openTickets.has(key)) openTickets.set(key, new Set());
    const thread = await interaction.channel.threads.create({
      name: `ticket-${interaction.user.username}`.slice(0, 100),
      type: ChannelType.PrivateThread,
      reason: `Ticket ni ${interaction.user.tag}`,
    });
    openTickets.get(key).add(thread.id);
    await thread.members.add(interaction.user.id).catch(() => {});
    await thread.send({
      content: `<@${interaction.user.id}> 🎫 Here is your ticket. Write down your issue, and an admin will assist you..`,
      embeds: [buildEmbed({ color: '#5865F2', title: 'Ticket Opened', description: `Opened By **${interaction.user.tag}** This ticket.` })],
    });
    await interaction.reply({
      content: `🎫 Ginawa ang ticket mo: <#${thread.id}>`,
      ephemeral: true,
    });
    return;
  }

  // --- Reaction role: toggle role ---
  if (id.startsWith('rr:')) {
    const idx = parseInt(id.split(':')[2], 10);
    const btn = gSettings.reactionrole && gSettings.reactionrole.buttons && gSettings.reactionrole.buttons[idx];
    if (!btn || !btn.roleId) throw new Error('Hindi nahanap ang config ng button na ito.');
    const role = interaction.guild.roles.cache.get(btn.roleId);
    if (!role) throw new Error('Hindi nahanap ang role (baka nabura).');
    const member = interaction.guild.members.cache.get(interaction.user.id)
      || await interaction.guild.members.fetch(interaction.user.id);
    const has = member.roles.cache.has(role.id);
    if (has) { await member.roles.remove(role.id, 'Reaction role via panel'); }
    else     { await member.roles.add(role.id, 'Reaction role via panel'); }
    await interaction.reply({
      content: has ? `❌ Tinanggal sa iyo ang role **${role.name}**.` : `✔️ You Got the Role **${role.name}**!`,
      ephemeral: true,
    });
    return;
  }

  // --- Giveaway: join ---
  if (id.startsWith('gw:')) {
    const gwId = id.slice(3);
    const gw = giveaways.get(`${u}:${gwId}`);
    if (!gw) {
      await interaction.reply({ content: 'This giveaway has ended or is no longer active.', ephemeral: true });
      return;
    }
    if (gw.entries.has(interaction.user.id)) {
      await interaction.reply({ content: 'You Have Joined! ', ephemeral: true });
      return;
    }
    gw.entries.add(interaction.user.id);
    await interaction.reply({ content: ' You have joined the giveaway!', ephemeral: true });
    return;
  }
}

// ---------- Bot lifecycle ----------
async function startBot(u) {
  await stopBot(u);
  const user = await getUser(u);
  if (!user || !user.token) throw new Error('Wala pang token.');
  const b = botOf(u);

  const c = new Client({
    intents: [
      GatewayIntentBits.Guilds,
      GatewayIntentBits.GuildMembers,
      GatewayIntentBits.GuildMessages,
      GatewayIntentBits.MessageContent,
    ],
  });

  c.on('messageCreate', async (m) => {
    if (m.author.bot || !m.guild) return;
    const text = m.content.toLowerCase();
    const dbUser = await getUser(u);
    const rules  = (dbUser && dbUser.rules[m.guild.id]) || [];
    const rule   = rules.find((r) => r.keyword && text.includes(r.keyword.toLowerCase()));
    if (rule) m.reply(rule.reply).catch(() => {});
  });

  c.on('guildMemberAdd', async (member) => {
    const dbUser  = await getUser(u);
    const gSet    = (dbUser && dbUser.settings && dbUser.settings[member.guild.id]) || {};
    const wEmbed  = gSet.welcomer;

    // New embed-based welcomer (takes priority)
    if (wEmbed && wEmbed.channelId && (wEmbed.title || wEmbed.description)) {
      const ch = member.guild.channels.cache.get(wEmbed.channelId);
      if (ch && ch.isTextBased()) {
        ch.send({
          embeds: [buildEmbed({
            color:       wEmbed.color,
            title:       fillPlaceholders(wEmbed.title, member),
            description: fillPlaceholders(wEmbed.description, member),
            footer:      fillPlaceholders(wEmbed.footer, member),
          })],
        }).catch(() => {});
      }
      return;
    }

    // Legacy plain-text welcome
    const w = dbUser && dbUser.welcome[member.guild.id];
    if (!w || !w.channelId || !w.text) return;
    const ch = member.guild.channels.cache.get(w.channelId);
    if (ch && ch.isTextBased()) {
      ch.send(
        w.text
          .replaceAll('{user}',   `<@${member.id}>`)
          .replaceAll('{server}', member.guild.name)
      ).catch(() => {});
    }
  });

  c.on('interactionCreate', (interaction) => {
    onInteraction(u, interaction).catch((e) => {
      interaction.reply({ content: '⚠️ Error: ' + e.message, ephemeral: true }).catch(() => {});
    });
  });

  c.on('error',           (e) => { b.lastError = e.message; });
  c.on('shardDisconnect', ()  => { b.status = 'reconnecting'; });
  c.on('shardResume',     ()  => { b.status = 'online'; });

  b.status    = 'connecting';
  b.lastError = '';
  try {
    await c.login(decrypt(user.token));
    b.client = c;
    b.status = 'online';
  } catch (e) {
    c.destroy();
    b.status    = 'offline';
    b.lastError = e.message;
    throw e;
  }
}

// ---------- Giveaway winner picker ----------
async function pickGiveawayWinner(gw) {
  try {
    const guild = gw.client.guilds.cache.get(gw.guildId);
    if (!guild) return;
    const channel = guild.channels.cache.get(gw.channelId);
    if (!channel) return;
    let pool = [...gw.entries];
    if (!pool.length) {
      const members = await guild.members.fetch();
      pool = [...members.filter((m) => !m.user.bot).keys()];
    }
    if (!pool.length) {
      channel.send({ embeds: [buildEmbed({ color: gw.color, title: gw.title, description: 'Walah sumali sa giveaway. 😢' })] }).catch(() => {});
      return;
    }
    const winnerId = pool[Math.floor(Math.random() * pool.length)];
    const msg = await channel.messages.fetch(gw.messageId).catch(() => null);
    if (msg) {
      await msg.edit({
        embeds: [buildEmbed({
          color: gw.color,
          title: gw.title,
          description: `🏁 Tapos na ang giveaway!\n🏆 **Panalo:** <@${winnerId}>\n🎁 **Premyo:** ${gw.prize}`,
          footer: 'Giveaway ended',
        })],
        components: [],
      }).catch(() => {});
    }
    await channel.send({
      content: `🏆 <@${winnerId}>`,
      embeds: [buildEmbed({
        color: '#FFD700',
        title: '🎉 Congrats!',
        description: `Panalo si <@${winnerId}> sa **${gw.prize}**!`,
      })],
    }).catch(() => {});
  } finally {
    giveaways.delete(`${gw.username}:${gw.gwId}`);
  }
}

// ---------- Sessions ----------
const sessions = new Map();
const hits     = new Map();

const limited = (key, max, windowMs) => {
  const now  = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  hits.set(key, list);
  return list.length >= max;
};
const hit = (key) => hits.set(key, [...(hits.get(key) || []), Date.now()]);

const parseCookies = (req) =>
  Object.fromEntries(
    (req.headers.cookie || '').split(';').map((s) => s.trim().split('=')).filter((p) => p[0])
  );

function startSession(res, username) {
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { user: username, exp: Date.now() + 7 * 24 * 3600 * 1000 });
  res.setHeader('Set-Cookie',
    `sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800` +
    (process.env.NODE_ENV === 'production' ? '; Secure' : '')
  );
}

const auth = async (req, res, next) => {
  const sid = parseCookies(req).sid;
  const s   = sessions.get(sid);
  if (s && s.exp > Date.now() && await userExists(s.user)) {
    req.user = s.user;
    req.sid  = sid;
    return next();
  }
  res.status(401).json({ error: 'Kailangan mag-login.' });
};

// ---------- App ----------
const app = express();
if (process.env.NODE_ENV === 'production') app.set('trust proxy', 1);
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const wrap = (fn) => async (req, res) => {
  try   { res.json((await fn(req, res)) || { ok: true }); }
  catch (e) { res.status(res.statusCode >= 400 ? res.statusCode : 400).json({ error: e.message }); }
};

// ---------- Public routes ----------
app.get('/api/config', (req, res) => res.json({ inviteRequired: !!INVITE_CODE }));

app.post('/api/register', wrap(async (req, res) => {
  const ip = req.ip;
  if (limited('r' + ip, 10, 3600 * 1000)) { res.status(429); throw new Error('Maraming register attempt. Subukan ulit mamaya.'); }
  hit('r' + ip);

  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (!/^[a-z0-9_]{3,20}$/.test(username)) throw new Error('Username: 3-20 letra, numero o underscore lang.');
  if (password.length < 8)   throw new Error('Dapat hindi bababa sa 8 characters ang password.');
  if (password.length > 200) throw new Error('Masyadong mahaba ang password.');
  if (INVITE_CODE && req.body.invite !== INVITE_CODE) throw new Error('Mali ang invite code.');
  if (await userExists(username)) throw new Error('Gamit na ang username na iyan.');

  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt);
  await saveUser({
    username,
    salt:    salt.toString('hex'),
    hash:    hash.toString('hex'),
    token:   '',
    rules:   {},
    welcome: {},
    settings: {},
  });
  startSession(res, username);
}));

app.post('/api/login', wrap(async (req, res) => {
  const ip = req.ip;
  if (limited('l' + ip, 8, 10 * 60 * 1000)) { res.status(429); throw new Error('Maraming maling try. Subukan ulit mamaya.'); }

  const username = String(req.body.username || '').trim().toLowerCase();
  const user     = await getUser(username);
  const given    = await scrypt(
    String(req.body.password || '').slice(0, 200),
    user ? Buffer.from(user.salt, 'hex') : DUMMY_SALT
  );
  if (!user || !crypto.timingSafeEqual(given, Buffer.from(user.hash, 'hex'))) {
    hit('l' + ip);
    res.status(401);
    throw new Error('Mali ang username o password.');
  }
  startSession(res, username);
}));

// ---------- Protected routes ----------
app.use('/api', auth);

app.post('/api/logout', wrap(async (req) => {
  sessions.delete(req.sid);
}));

app.param('id', (req, res, next, id) =>
  /^\d{5,25}$/.test(id) ? next() : res.status(400).json({ error: 'Invalid server id.' })
);

const guildOf = (req) => {
  const c = botOf(req.user).client;
  const g = c && c.guilds.cache.get(req.params.id);
  if (!g) throw new Error('Hindi nahanap ang server (offline ba ang bot?).');
  return g;
};

// Read/patch this user's per-guild settings
const getGuildSettings = async (userId, guildId) => {
  const user = await getUser(userId);
  user.settings = user.settings || {};
  return user;
};
const setGuildSetting = async (user, guildId, key, value) => {
  user.settings = user.settings || {};
  user.settings[guildId] = user.settings[guildId] || {};
  user.settings[guildId][key] = value;
  await saveUser(user);
};

app.get('/api/state', wrap(async (req) => {
  const b    = botOf(req.user);
  const user = await getUser(req.user);
  return {
    username:  req.user,
    status:    b.status,
    lastError: b.lastError,
    hasToken:  !!(user && user.token),
    tag:       b.client ? b.client.user.tag : null,
    guilds:    b.client
      ? b.client.guilds.cache.map((g) => ({ id: g.id, name: g.name, members: g.memberCount }))
      : [],
  };
}));

app.post('/api/token', wrap(async (req) => {
  const t = String(req.body.token || '').trim();
  if (t.length < 50) throw new Error('Mukhang hindi valid ang token.');
  const user  = await getUser(req.user);
  user.token  = encrypt(t);
  await saveUser(user);
  await startBot(req.user);
}));

app.post('/api/bot/start',  wrap(async (req) => { await startBot(req.user); }));
app.post('/api/bot/stop',   wrap(async (req) => { await stopBot(req.user); }));

app.delete('/api/token', wrap(async (req) => {
  await stopBot(req.user);
  const user = await getUser(req.user);
  user.token  = '';
  await saveUser(user);
}));

app.get('/api/guild/:id', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const members = await g.members.fetch({ limit: 100 });
  const settings = (user.settings && user.settings[g.id]) || {};
  return {
    channels: g.channels.cache
      .filter((c) => c.type === ChannelType.GuildText)
      .map((c) => ({ id: c.id, name: c.name })),
    roles: g.roles.cache
      .filter((r) => r.name !== '@everyone' && !r.managed)
      .map((r) => ({ id: r.id, name: r.name })),
    members: members.map((m) => ({
      id:  m.id,
      name: m.displayName,
      tag:  m.user.username,
      bot:  m.user.bot,
    })),
    rules:    user.rules[g.id]   || [],
    welcome:  user.welcome[g.id] || { channelId: '', text: '' },
    settings: {
      welcomer:      settings.welcomer      || {},
      birthday:      settings.birthday      || {},
      verification:  settings.verification  || {},
      ticket:        settings.ticket        || { buttons: [] },
      reactionrole:  settings.reactionrole  || { buttons: [] },
      events:        settings.events        || [],
      giveaways:     settings.giveaways     || [],
    },
  };
}));

app.post('/api/guild/:id/send', wrap(async (req) => {
  const ch = guildOf(req).channels.cache.get(req.body.channelId);
  if (!ch || !ch.isTextBased()) throw new Error('Pumili ng text channel.');
  const content = String(req.body.content || '').trim();
  if (!content) throw new Error('Walang laman ang mensahe.');
  await ch.send(content.slice(0, 2000));
}));

app.post('/api/guild/:id/kick', wrap(async (req) => {
  await guildOf(req).members.kick(req.body.userId, 'Via panel');
}));
app.post('/api/guild/:id/ban', wrap(async (req) => {
  await guildOf(req).members.ban(req.body.userId, { reason: 'Via panel' });
}));

app.put('/api/guild/:id/rules', wrap(async (req) => {
  const user = await getUser(req.user);
  user.rules[req.params.id] = (Array.isArray(req.body.rules) ? req.body.rules : [])
    .map((r) => ({
      keyword: String(r.keyword || '').trim(),
      reply:   String(r.reply   || '').slice(0, 2000),
    }))
    .filter((r) => r.keyword && r.reply);
  await saveUser(user);
}));

app.put('/api/guild/:id/welcome', wrap(async (req) => {
  const user = await getUser(req.user);
  user.welcome[req.params.id] = {
    channelId: String(req.body.channelId || ''),
    text:      String(req.body.text      || '').slice(0, 2000),
  };
  await saveUser(user);
}));

// ════════════════════════════════════════════════════
//  NEW FEATURE ROUTES
// ════════════════════════════════════════════════════

// --- 1. Welcomer: save embed config + send preview ---
app.put('/api/guild/:id/welcomer', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const cfg  = {
    channelId:   String(req.body.channelId || ''),
    color:       String(req.body.color     || '#5865F2'),
    title:       String(req.body.title     || '').slice(0, 256),
    description: String(req.body.description || '').slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
  };
  await setGuildSetting(user, g.id, 'welcomer', cfg);

  // Send a live preview to the channel
  if (cfg.channelId) {
    const ch = textChannelOf(g, cfg.channelId);
    await ch.send({
      embeds: [buildEmbed({
        color: cfg.color,
        title: cfg.title || 'Welcome!',
        description: (cfg.description || 'Welcome sa server, {user}!').replaceAll('{user}', `@bagong-member`),
        footer: cfg.footer,
      })],
    });
  }
  return { ok: true };
}));

// --- 2. Birthday: save announcement channel + role ---
app.put('/api/guild/:id/birthday', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const cfg  = {
    channelId:   String(req.body.channelId || ''),
    roleId:      String(req.body.roleId    || ''),
    color:       String(req.body.color     || '#FF73FA'),
    title:       String(req.body.title     || '').slice(0, 256),
    description: String(req.body.description || '').slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
  };
  await setGuildSetting(user, g.id, 'birthday', cfg);

  // Send a test announcement to the channel
  if (cfg.channelId) {
    const ch = textChannelOf(g, cfg.channelId);
    const e = buildEmbed(cfg);
    if (cfg.roleId) e.addFields({ name: 'Birthday Role', value: `<@&${cfg.roleId}>`, inline: true });
    await ch.send({ embeds: [e] });
  }
  return { ok: true };
}));

// --- 3. Verification: send embed with a role-giving button ---
app.post('/api/guild/:id/verification', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const roleId = String(req.body.roleId || '');
  if (!roleId) throw new Error('Pumili ng role na ibibigay.');
  if (!g.roles.cache.get(roleId)) throw new Error('Hindi nahanap ang role sa server.');

  const cfg = {
    channelId:   String(req.body.channelId || ''),
    roleId,
    color:       String(req.body.color     || '#57F287'),
    title:       String(req.body.title     || 'Verify').slice(0, 256),
    description: String(req.body.description || '').slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
  };
  await setGuildSetting(user, g.id, 'verification', cfg);

  const ch = textChannelOf(g, cfg.channelId);
  const embed = buildEmbed(cfg);
  embed.addFields({ name: 'Role', value: `<@&${roleId}>`, inline: true });

  const button = new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setCustomId(`vrf:${req.user}:${roleId}`)
      .setLabel('✅ Verify')
      .setStyle(ButtonStyle.Success)
  );
  const msg = await ch.send({ embeds: [embed], components: [button] });
  return { ok: true, messageId: msg.id };
}));

// --- 4. Ticket: send embed with (multiple) ticket buttons ---
app.post('/api/guild/:id/ticket', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const buttons = (Array.isArray(req.body.buttons) ? req.body.buttons : [])
    .map((b) => ({
      label: String(b.label || '').trim().slice(0, 80),
      style: String(b.style || 'primary').toLowerCase(),
    }))
    .filter((b) => b.label)
    .slice(0, 25);
  if (!buttons.length) throw new Error('Magdagdag ng kahit isang button.');

  const cfg = {
    color:       String(req.body.color     || '#5865F2'),
    title:       String(req.body.title     || '🎫 Tickets').slice(0, 256),
    description: String(req.body.description || '').slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
    buttons,
  };
  await setGuildSetting(user, g.id, 'ticket', cfg);

  const ch = textChannelOf(g, String(req.body.channelId || ''));
  const embed = buildEmbed(cfg);
  const components = rowsOf(
    buttons.map((b) => new ButtonBuilder()
      .setCustomId(`tkt:${req.user}`)
      .setLabel(b.label)
      .setStyle(styleOf(b.style))
    )
  );
  const msg = await ch.send({ embeds: [embed], components });
  return { ok: true, messageId: msg.id };
}));

// --- 5. Reaction role: send embed with role-toggle buttons ---
app.post('/api/guild/:id/reactionrole', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const buttons = (Array.isArray(req.body.buttons) ? req.body.buttons : [])
    .map((b) => ({
      label:  String(b.label  || '').trim().slice(0, 80),
      roleId: String(b.roleId || '').trim(),
      style:  String(b.style  || 'secondary').toLowerCase(),
    }))
    .filter((b) => b.label && b.roleId)
    .slice(0, 25);
  if (!buttons.length) throw new Error('Magdagdag ng kahit isang role button.');
  for (const b of buttons) {
    if (!g.roles.cache.get(b.roleId)) throw new Error(`Hindi valid ang role ID: ${b.roleId}`);
  }

  const cfg = {
    color:       String(req.body.color     || '#EB459E'),
    title:       String(req.body.title     || 'Reaction Roles').slice(0, 256),
    description: String(req.body.description || '').slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
    buttons,
  };
  await setGuildSetting(user, g.id, 'reactionrole', cfg);

  const ch = textChannelOf(g, String(req.body.channelId || ''));
  const embed = buildEmbed(cfg);
  const components = rowsOf(
    buttons.map((b, i) => new ButtonBuilder()
      .setCustomId(`rr:${req.user}:${i}`)
      .setLabel(b.label)
      .setStyle(styleOf(b.style))
    )
  );
  const msg = await ch.send({ embeds: [embed], components });
  return { ok: true, messageId: msg.id };
}));

// --- 6. Events: announce a server event as an embed ---
app.post('/api/guild/:id/event', wrap(async (req) => {
  const g    = guildOf(req);
  const user = await getUser(req.user);
  const cfg  = {
    color:       String(req.body.color     || '#FEE75C'),
    title:       String(req.body.title     || '').slice(0, 256),
    description: String(req.body.description || '').slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
  };
  const eventName = String(req.body.eventName || '').trim().slice(0, 256);
  const when      = String(req.body.when || '').trim().slice(0, 256);
  if (!cfg.title && !eventName) throw new Error('Maglagay ng event title.');

  const list = (user.settings && user.settings[g.id] && user.settings[g.id].events) || [];
  list.push({ eventName, when, title: cfg.title, sentAt: Date.now() });
  await setGuildSetting(user, g.id, 'events', list.slice(-50));

  const ch = textChannelOf(g, String(req.body.channelId || ''));
  const embed = buildEmbed(cfg);
  if (eventName) embed.addFields({ name: '📌 Event',   value: eventName, inline: true });
  if (when)      embed.addFields({ name: '🕒 When',    value: when,      inline: true });
  embed.setAuthor({ name: '📅 Server Event' });
  const msg = await ch.send({ embeds: [embed] });
  return { ok: true, messageId: msg.id };
}));

// --- 7. Giveaway: send embed, pick winner after duration ---
app.post('/api/guild/:id/giveaway', wrap(async (req) => {
  const g     = guildOf(req);
  const user  = await getUser(req.user);
  const b     = botOf(req.user);
  const prize    = String(req.body.prize || '').trim().slice(0, 256);
  const duration = Math.max(1, Math.min(43200, parseInt(req.body.duration, 10) || 10)); // minutes
  if (!prize) throw new Error('Ilagay ang premyo.');

  const cfg = {
    color:       String(req.body.color     || '#F1C40F'),
    title:       String(req.body.title     || '🎉 GIVEAWAY 🎉').slice(0, 256),
    description: String(req.body.description || `Premyo: **${prize}**\nI-click ang button para sumali!`).slice(0, 4000),
    footer:      String(req.body.footer    || '').slice(0, 2048),
    image:       String(req.body.image     || ''),
    thumbnail:   String(req.body.thumbnail || ''),
  };

  const ch = textChannelOf(g, String(req.body.channelId || ''));
  const endsAt = new Date(Date.now() + duration * 60 * 1000);
  const embed = buildEmbed(cfg);
  embed.addFields(
    { name: '🎁 Premyo',     value: prize, inline: true },
    { name: '⏱️ Katapusan', value: `<t:${Math.floor(endsAt.getTime() / 1000)}:R>`, inline: true },
  );

  const button = new ActionRowBuilder().addComponents(
    new ButtonBuilder()
      .setCustomId(`gw:${req.user}:${'g' + (++gwCounter)}`)
      .setLabel('🎁 Join Giveaway')
      .setStyle(ButtonStyle.Primary)
  );
  const msg = await ch.send({ embeds: [embed], components: [button] });

  const gwId = 'g' + gwCounter;
  const gw = {
    username: req.user,
    client:   b.client,
    guildId:  g.id,
    channelId: ch.id,
    messageId: msg.id,
    prize,
    color: cfg.color,
    title: cfg.title,
    entries: new Set(),
    endsAt: endsAt.getTime(),
    gwId,
  };
  giveaways.set(`${req.user}:${gwId}`, gw);
  setTimeout(() => pickGiveawayWinner(gw), duration * 60 * 1000);

  const list = (user.settings && user.settings[g.id] && user.settings[g.id].giveaways) || [];
  list.push({ prize, duration, messageId: msg.id, channelId: ch.id, sentAt: Date.now() });
  await setGuildSetting(user, g.id, 'giveaways', list.slice(-50));
  return { ok: true, messageId: msg.id, endsAt: endsAt.toISOString() };
}));

// ---------- Boot ----------
const PORT = process.env.PORT || 3000;

(async () => {
  await dbInit();
  console.log('Database ready.');

  app.listen(PORT, async () => {
    console.log(`Panel running on port ${PORT}`);

    const result = await pool.query('SELECT username, token FROM users WHERE token != \'\'');
    for (const row of result.rows) {
      try {
        await startBot(row.username);
        console.log(`Bot online: ${row.username}`);
      } catch (e) {
        console.error(`Bot error (${row.username}):`, e.message);
      }
    }
  });
})();

process.on('unhandledRejection', (e) => console.error('Unhandled:', e));
