import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;

// Standard Interactions API client for mid-tour Q&A
const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    },
  },
});

// Audio TTS requires v1beta with module-scope initialization
const audioAi = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  apiVersion: 'v1beta',
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    },
  },
});

const ALLOWED_VOICES = new Set(['Kore', 'Puck', 'Charon', 'Fenrir', 'Zephyr']);
const MAX_TEXT_LENGTH = 3000;
const MAX_AUDIO_CACHE = 48;

interface CachedAudio {
  audioBase64: string;
  mimeType: string;
}

const audioCache = new Map<string, CachedAudio>();

interface FirebaseAppletConfig {
  apiKey?: string;
  projectId?: string;
  firestoreDatabaseId?: string;
}

function getFirebaseAppletConfig(): FirebaseAppletConfig | null {
  try {
    const configPath = path.resolve(__dirname, 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return null;
    const raw = fs.readFileSync(configPath, 'utf8');
    return JSON.parse(raw) as FirebaseAppletConfig;
  } catch {
    return null;
  }
}

function getFirebaseApiKey(): string | null {
  const cfg = getFirebaseAppletConfig();
  return typeof cfg?.apiKey === 'string' && cfg.apiKey ? cfg.apiKey : null;
}

const HOP_BY_HOP_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'accept-encoding',
  'origin',
  'referer',
  'cookie',
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-encoding',
  'content-length',
  'alt-svc',
]);

function isAllowedFirestoreProxyPath(
  pathname: string,
  searchParams: URLSearchParams
): boolean {
  if (pathname.includes('..') || pathname.includes('//')) {
    return false;
  }

  const cfg = getFirebaseAppletConfig();
  const projectId = cfg?.projectId;
  const databaseId = cfg?.firestoreDatabaseId || '(default)';
  const expectedDbPath = projectId ? `projects/${projectId}/databases/${databaseId}` : null;

  if (pathname.startsWith('/google.firestore.v1.Firestore/')) {
    if (!expectedDbPath) return true;
    const dbParam = searchParams.get('database') || '';
    return !dbParam || dbParam === expectedDbPath;
  }

  if (pathname.startsWith('/v1/projects/')) {
    if (!expectedDbPath) return true;
    return pathname.startsWith(`/v1/${expectedDbPath}`);
  }

  return false;
}

function firestoreProxyMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (
    !req.path.startsWith('/google.firestore.v1.Firestore/') &&
    !req.path.startsWith('/v1/projects/')
  ) {
    next();
    return;
  }

  let upstreamUrl: URL;
  try {
    upstreamUrl = new URL(req.originalUrl, 'https://firestore.googleapis.com');
  } catch {
    res.status(400).json({ error: 'Invalid Firestore proxy URL.' });
    return;
  }

  if (
    upstreamUrl.origin !== 'https://firestore.googleapis.com' ||
    !isAllowedFirestoreProxyPath(upstreamUrl.pathname, upstreamUrl.searchParams)
  ) {
    res.status(403).json({ error: 'Forbidden proxy target.' });
    return;
  }

  const forwardedHeaders: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(req.headers)) {
    if (!value) continue;
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_REQUEST_HEADERS.has(lower)) continue;
    forwardedHeaders[key] = value;
  }
  forwardedHeaders['accept-encoding'] = 'identity';

  let finished = false;
  const upstreamReq = https.request(
    {
      hostname: 'firestore.googleapis.com',
      port: 443,
      path: `${upstreamUrl.pathname}${upstreamUrl.search}`,
      method: req.method,
      headers: forwardedHeaders,
    },
    (upstreamRes) => {
      const responseHeaders: Record<string, string | string[]> = {};
      for (const [key, value] of Object.entries(upstreamRes.headers)) {
        if (!value) continue;
        const lower = key.toLowerCase();
        if (HOP_BY_HOP_RESPONSE_HEADERS.has(lower)) continue;
        responseHeaders[key] = value;
      }
      responseHeaders['X-Accel-Buffering'] = 'no';
      responseHeaders['Cache-Control'] = 'no-cache, no-transform';

      res.writeHead(upstreamRes.statusCode || 502, responseHeaders);
      res.flushHeaders?.();
      upstreamRes.pipe(res);

      upstreamRes.on('end', () => {
        finished = true;
      });
      upstreamRes.on('error', () => {
        if (!res.headersSent) {
          res.status(502).end();
        } else {
          res.end();
        }
      });
    }
  );

  upstreamReq.on('error', (err) => {
    console.error('[Firestore Proxy Error]', err.message);
    if (!res.headersSent) {
      res.status(502).json({ error: 'Could not reach Cloud Firestore backend.' });
    } else {
      res.end();
    }
  });

  res.on('close', () => {
    if (!finished) {
      upstreamReq.destroy();
    }
  });

  req.pipe(upstreamReq);
}

interface VerifiedFirebaseUser {
  uid: string;
  email: string;
  emailVerified: boolean;
}

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'fareshhh93@gmail.com').trim().toLowerCase();

async function verifyFirebaseBearerUser(
  authHeader: string | undefined
): Promise<VerifiedFirebaseUser | null> {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const idToken = authHeader.slice(7).trim();
  if (!idToken || idToken.length > 4096) {
    return null;
  }
  const firebaseApiKey = getFirebaseApiKey();
  if (!firebaseApiKey) {
    return null;
  }

  const verifyRes = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseApiKey)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    }
  );
  if (!verifyRes.ok) {
    return null;
  }
  const data = (await verifyRes.json()) as {
    users?: Array<{ localId?: string; email?: string; emailVerified?: boolean }>;
  };
  const user = data.users?.[0];
  if (!user?.localId) return null;
  return {
    uid: user.localId,
    email: typeof user.email === 'string' ? user.email.trim().toLowerCase() : '',
    emailVerified: Boolean(user.emailVerified),
  };
}

async function verifyFirebaseBearerToken(authHeader: string | undefined): Promise<string | null> {
  const user = await verifyFirebaseBearerUser(authHeader);
  return user?.uid || null;
}

interface ZipEntryInput {
  name: string;
  data: Buffer;
}

function buildZipBuffer(entries: ZipEntryInput[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const cleanName = entry.name.replace(/\\/g, '/').replace(/^\/+/, '');
    const nameBuf = Buffer.from(cleanName, 'utf8');
    const raw = entry.data;
    const compressed = zlib.deflateRawSync(raw);
    const crc = zlib.crc32(raw) >>> 0;

    // Local file header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // deflate
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0x5421, 12); // mod date
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(raw.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    // Central directory header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x5421, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(raw.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralSize = centralParts.reduce((sum, b) => sum + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

const SOURCE_ALLOWED_FILES = [
  'index.html',
  'package.json',
  'package-lock.json',
  'bun.lock',
  'tsconfig.json',
  'vite.config.ts',
  'eslint.config.js',
  'metadata.json',
  'firebase-applet-config.json',
  'firebase-blueprint.json',
  'firestore.rules',
  '.env.example',
  '.gitignore',
  'server.ts',
];

const SOURCE_ALLOWED_DIRS = ['src', 'public'];

function shouldExcludeEntry(relPath: string): boolean {
  const base = path.posix.basename(relPath);
  if (
    base === 'node_modules' ||
    base === '.git' ||
    base === '.aistudio' ||
    base === 'dist' ||
    base === 'server.js' ||
    base.endsWith('.log') ||
    base.endsWith('.local') ||
    base.endsWith('.pem') ||
    base.endsWith('.key')
  ) {
    return true;
  }
  if (base.startsWith('.env') && base !== '.env.example') {
    return true;
  }
  return false;
}

function collectDirectoryFiles(
  baseRoot: string,
  dirAbs: string,
  prefixPosix: string,
  out: ZipEntryInput[],
  maxBytes: number,
  state: { totalBytes: number }
): void {
  const resolvedBase = path.resolve(baseRoot);
  const resolvedDir = path.resolve(dirAbs);
  if (resolvedDir !== resolvedBase && !resolvedDir.startsWith(resolvedBase + path.sep)) {
    return;
  }
  if (!fs.existsSync(resolvedDir)) return;

  const items = fs.readdirSync(resolvedDir);
  for (const item of items) {
    const relPosix = prefixPosix ? `${prefixPosix}/${item}` : item;
    if (shouldExcludeEntry(relPosix)) continue;

    const fullPath = path.resolve(resolvedDir, item);
    if (!fullPath.startsWith(resolvedBase + path.sep)) continue;

    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(fullPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) continue;

    if (stat.isDirectory()) {
      collectDirectoryFiles(resolvedBase, fullPath, relPosix, out, maxBytes, state);
    } else if (stat.isFile()) {
      if (state.totalBytes + stat.size > maxBytes) {
        throw new Error('ARCHIVE_SIZE_LIMIT');
      }
      const data = fs.readFileSync(fullPath);
      state.totalBytes += data.length;
      out.push({ name: relPosix, data });
    }
  }
}

function patchFirebaseForCloudflare(content: string): string {
  const target = `    ...(isBrowser
      ? {
          host: window.location.host,
          ssl: window.location.protocol === 'https:',
        }
      : {}),`;
  const replacement = `    ...(isBrowser && import.meta.env.VITE_USE_FIRESTORE_PROXY === 'true'
      ? {
          host: window.location.host,
          ssl: window.location.protocol === 'https:',
        }
      : {}),`;
  return content.includes(target) ? content.replace(target, replacement) : content;
}

const CLOUDFLARE_README = `# LabCare Pro — Cloudflare Pages Deployment Guide

1. Extract this ZIP and upload it to a GitHub/GitLab repository (or run locally).
2. In **Cloudflare Dashboard → Workers & Pages → Create → Pages**:
   - **Framework preset**: Vite
   - **Build command**: \`npm run build\`
   - **Build output directory**: \`dist\`
3. Wait for deployment to finish and copy your \`.pages.dev\` URL.
4. Go to **Firebase Console → Authentication → Settings → Authorized domains** and add your Cloudflare domain (e.g. \`your-project.pages.dev\`).

> Direct upload option: run \`npm install && npm run build\` on your machine, then upload the generated \`dist/\` folder to **Cloudflare Pages → Upload assets**.
> \`public/_redirects\` (\`/* /index.html 200\`) is included automatically so routes like \`/admin\` work on Cloudflare Pages.
> Firestore is configured to connect directly to Google's servers by default in this exported source package (no Express proxy required on Cloudflare Pages).
`;

const TTS_CACHE_DIR = path.join(os.tmpdir(), 'labcare-tts-cache');

function getCacheKey(voice: string, text: string): string {
  return crypto.createHash('sha256').update(`${voice}::${text}`).digest('hex');
}

function getCachedAudio(key: string): CachedAudio | null {
  const mem = audioCache.get(key);
  if (mem) return mem;

  if (!/^[a-f0-9]{64}$/.test(key)) return null;
  try {
    const filePath = path.join(TTS_CACHE_DIR, `${key}.json`);
    if (!fs.existsSync(filePath)) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<CachedAudio>;
    if (typeof parsed.audioBase64 === 'string' && typeof parsed.mimeType === 'string') {
      const entry: CachedAudio = {
        audioBase64: parsed.audioBase64,
        mimeType: parsed.mimeType,
      };
      setCachedAudioMemOnly(key, entry);
      return entry;
    }
  } catch {
    // Ignore corrupt cache entries
  }
  return null;
}

function setCachedAudioMemOnly(key: string, entry: CachedAudio): void {
  if (audioCache.has(key)) {
    audioCache.delete(key);
  } else if (audioCache.size >= MAX_AUDIO_CACHE) {
    const oldestKey = audioCache.keys().next().value;
    if (oldestKey) audioCache.delete(oldestKey);
  }
  audioCache.set(key, entry);
}

function setCachedAudio(key: string, entry: CachedAudio): void {
  setCachedAudioMemOnly(key, entry);
  if (!/^[a-f0-9]{64}$/.test(key)) return;
  try {
    fs.mkdirSync(TTS_CACHE_DIR, { recursive: true });
    fs.writeFileSync(path.join(TTS_CACHE_DIR, `${key}.json`), JSON.stringify(entry), 'utf8');
  } catch {
    // Ignore disk cache write failures
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(firestoreProxyMiddleware);
  app.use(express.json({ limit: '24kb' }));

  app.post('/api/tts', async (req: Request, res: Response) => {
    try {
      const uid = await verifyFirebaseBearerToken(req.headers.authorization);
      if (!uid) {
        return res.status(401).json({
          error: 'يجب تسجيل الدخول بحساب Google أولاً لتشغيل الشرح الصوتي.',
        });
      }

      if (!process.env.GEMINI_API_KEY) {
        return res.status(503).json({
          error: 'خدمة الصوت الذكي غير مهيأة حاليًا (مفتاح GEMINI_API_KEY غير متوفر).',
        });
      }

      const body = req.body as { text?: unknown; voice?: unknown; style?: unknown };
      const rawText = typeof body?.text === 'string' ? body.text.trim() : '';
      if (!rawText) {
        return res.status(400).json({ error: 'نص الشرح الصوتي مطلوب.' });
      }
      if (rawText.length > MAX_TEXT_LENGTH) {
        return res.status(400).json({ error: 'نص الشرح أطول من الحد المسموح.' });
      }

      const requestedVoice = typeof body?.voice === 'string' ? body.voice.trim() : 'Kore';
      const voice = ALLOWED_VOICES.has(requestedVoice) ? requestedVoice : 'Kore';

      const cacheKey = getCacheKey(voice, rawText);
      const cached = getCachedAudio(cacheKey);
      if (cached) {
        return res.json(cached);
      }

      const style =
        typeof body?.style === 'string' && body.style.trim()
          ? body.style.trim().slice(0, 220)
          : 'Warm, clear, confident Arabic software presenter guiding a medical lab client step by step';

      const interaction = await audioAi.interactions.create({
        model: 'gemini-3.8-flash-lite-tts',
        input: [
          {
            type: 'text',
            text: rawText,
            annotations: [
              {
                type: 'speech_metadata',
                style,
              },
            ],
          },
        ],
        response_format: { type: 'audio' },
        generation_config: {
          speech_config: [
            {
              voice,
            },
          ],
        },
        store: false,
      });

      const audio = interaction.output_audio;
      if (!audio?.data) {
        return res.status(502).json({
          error: 'لم يتم استلام ملف صوتي من خدمة الذكاء الاصطناعي.',
        });
      }

      const payload: CachedAudio = {
        audioBase64: audio.data,
        mimeType: audio.mime_type || 'audio/wav',
      };
      setCachedAudio(cacheKey, payload);
      return res.json(payload);
    } catch (error) {
      const errObj = error as { status?: number; message?: string };
      const status = typeof errObj?.status === 'number' ? errObj.status : 500;

      if (status === 429) {
        console.warn('[TTS Rate Limit]', errObj?.message || '429');
        return res.status(429).json({
          code: 'RATE_LIMITED',
          error:
            'تم استهلاك الحد المجاني اليومي للصوت الذكي (10 طلبات يومياً) — يمكنك المتابعة بالصوت البديل أو بالوضع المرئي، أو ترقية المفتاح في Settings > Secrets.',
        });
      }
      console.error('[TTS Error]', errObj?.message || error);
      if (status === 403 || status === 401) {
        return res.status(502).json({
          error: 'تعذر التحقق من صلاحية مفتاح الذكاء الاصطناعي في Settings > Secrets.',
        });
      }
      return res.status(500).json({
        error: 'حدث خطأ أثناء توليد الشرح الصوتي بالذكاء الاصطناعي.',
      });
    }
  });

  app.post('/api/tour-qa', async (req: Request, res: Response) => {
    try {
      const uid = await verifyFirebaseBearerToken(req.headers.authorization);
      if (!uid) {
        return res.status(401).json({
          error: 'يجب تسجيل الدخول بحساب Google أولاً لطرح سؤال أثناء الشرح.',
        });
      }

      if (!process.env.GEMINI_API_KEY) {
        return res.status(503).json({
          error: 'خدمة المساعد الذكي غير مهيأة حاليًا (مفتاح GEMINI_API_KEY غير متوفر).',
        });
      }

      const body = req.body as {
        question?: unknown;
        chapterLabel?: unknown;
        sceneTitle?: unknown;
        activeStepLabel?: unknown;
        sectionSummary?: unknown;
        visibleElements?: unknown;
      };

      const question = typeof body?.question === 'string' ? body.question.trim() : '';
      if (!question) {
        return res.status(400).json({ error: 'اكتب سؤالك الأول علشان أجاوبك.' });
      }
      if (question.length > 600) {
        return res.status(400).json({ error: 'السؤال طويل شوية، ممكن تختصره في سطرين؟' });
      }

      const chapterLabel =
        typeof body?.chapterLabel === 'string' ? body.chapterLabel.trim().slice(0, 120) : '';
      const sceneTitle =
        typeof body?.sceneTitle === 'string' ? body.sceneTitle.trim().slice(0, 160) : '';
      const activeStepLabel =
        typeof body?.activeStepLabel === 'string' ? body.activeStepLabel.trim().slice(0, 180) : '';
      const sectionSummary =
        typeof body?.sectionSummary === 'string' ? body.sectionSummary.trim().slice(0, 320) : '';
      const visibleElements = Array.isArray(body?.visibleElements)
        ? body.visibleElements
            .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
            .slice(0, 18)
            .map((v) => v.trim().slice(0, 60))
            .join(' | ')
        : '';

      const contextLines = [
        chapterLabel ? `القسم الحالي: ${chapterLabel}` : '',
        sceneTitle ? `عنوان الشاشة: ${sceneTitle}` : '',
        activeStepLabel ? `العنصر المعلم عليه الآن: ${activeStepLabel}` : '',
        sectionSummary ? `ملخص القسم: ${sectionSummary}` : '',
        visibleElements ? `الأزرار والعناصر الظاهرة فعليًا على الشاشة: ${visibleElements}` : '',
        `سؤال المستخدم: ${question}`,
      ]
        .filter(Boolean)
        .join('\n');

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        input: contextLines,
        system_instruction:
          'أنت مساعد شرح تفاعلي ذكي داخل نظام إدارة معامل التحاليل "لاب كير برو" (LabCare Pro).\n' +
          'قواعد الإجابة:\n' +
          '1. اتكلم بالعربي المصري المبسّط، وبجمل قصيرة وواضحة ومباشرة.\n' +
          '2. اعتمد فقط على اللي ظاهر فعليًا في الشاشة وأقسام البرنامج الحقيقية (لوحة التحكم، المواعيد والاستقبال، المرضى، الزيارات والنتائج والتقارير، الزيارات المنزلية، إدارة المعمل والباركود، المتابعة الذكية، المناطق، مركز الرسائل، دليل التحاليل، المخزون، المالية، التعاقدات، المستخدمون، التحكم المتقدم، تصميم التقرير، محرر الرسائل، الإعدادات).\n' +
          '3. ما تخترعش أي زر أو ميزة مش موجودة؛ ولو الحاجة مش ظاهرة في الشاشة الحالية قول للمستخدم بوضوح إنها مش متاحة هنا أو موجودة في قسم تاني.\n' +
          '4. لو الإجابة ليها خطوات عملية، اكتبها مرقّمة (1، 2، 3) ووضّح اسم الزر وبيعمل إيه ومتى يحتاجه المستخدم.',
        generation_config: {
          thinking_level: 'low',
        },
        store: false,
      });

      const answer = interaction.output_text?.trim();
      if (!answer) {
        return res.status(502).json({
          error: 'ما قدرتش أستخرج إجابة واضحة دلوقتي، جرب تسأل بصياغة تانية.',
        });
      }

      return res.json({ answer });
    } catch (error) {
      const errObj = error as { status?: number; message?: string };
      const status = typeof errObj?.status === 'number' ? errObj.status : 500;
      console.error('[Tour Q&A Error]', errObj?.message || error);

      if (status === 429) {
        return res.status(429).json({
          error: 'في ضغط مؤقت على المساعد الذكي، استنى ثواني وجرب تاني.',
        });
      }
      if (status === 403 || status === 401) {
        return res.status(502).json({
          error: 'تعذر التحقق من صلاحية مفتاح الذكاء الاصطناعي في الإعدادات.',
        });
      }
      return res.status(500).json({
        error: 'حصلت مشكلة بسيطة أثناء الرد على سؤالك، جرب مرة تانية.',
      });
    }
  });

  app.get('/api/admin/download-source', async (req: Request, res: Response) => {
    try {
      const user = await verifyFirebaseBearerUser(req.headers.authorization);
      if (!user) {
        return res.status(401).json({ error: 'يجب تسجيل الدخول بحساب Google أولاً.' });
      }
      if (!user.emailVerified || user.email !== ADMIN_EMAIL) {
        return res.status(403).json({ error: 'هذا التحميل متاح لحساب المسؤول فقط.' });
      }

      const rootDir = path.resolve(__dirname);
      const entries: ZipEntryInput[] = [];
      const state = { totalBytes: 0 };
      const maxBytes = 60 * 1024 * 1024; // 60 MB safety cap

      // Source archive mode (allowlisted files & folders only)
      for (const relFile of SOURCE_ALLOWED_FILES) {
        if (shouldExcludeEntry(relFile)) continue;
        const fullPath = path.resolve(rootDir, relFile);
        if (!fullPath.startsWith(rootDir + path.sep)) continue;
        if (!fs.existsSync(fullPath)) continue;
        const stat = fs.lstatSync(fullPath);
        if (stat.isSymbolicLink() || !stat.isFile()) continue;
        const data = fs.readFileSync(fullPath);
        state.totalBytes += data.length;
        if (state.totalBytes > maxBytes) {
          return res.status(413).json({ error: 'حجم الأرشيف يتجاوز الحد المسموح.' });
        }
        entries.push({ name: relFile, data });
      }

      for (const relDir of SOURCE_ALLOWED_DIRS) {
        const dirAbs = path.resolve(rootDir, relDir);
        collectDirectoryFiles(rootDir, dirAbs, relDir, entries, maxBytes, state);
      }

      // In the exported source ZIP only, default Firestore to direct mode for Cloudflare Pages
      for (let i = 0; i < entries.length; i++) {
        if (entries[i].name === 'src/lib/firebase.ts') {
          entries[i] = {
            name: entries[i].name,
            data: Buffer.from(patchFirebaseForCloudflare(entries[i].data.toString('utf8')), 'utf8'),
          };
          break;
        }
      }

      if (!entries.some((e) => e.name === 'public/_redirects')) {
        entries.push({
          name: 'public/_redirects',
          data: Buffer.from('/* /index.html 200\n', 'utf8'),
        });
      }

      entries.push({
        name: 'README-CLOUDFLARE.md',
        data: Buffer.from(CLOUDFLARE_README, 'utf8'),
      });

      const zipBuffer = buildZipBuffer(entries);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader(
        'Content-Disposition',
        'attachment; filename="labcare-source-cloudflare.zip"'
      );
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      return res.status(200).send(zipBuffer);
    } catch (error) {
      const msg = error instanceof Error ? error.message : '';
      if (msg === 'ARCHIVE_SIZE_LIMIT') {
        return res.status(413).json({ error: 'حجم ملفات المشروع تجاوز الحد المسموح للتحميل.' });
      }
      console.error('[Download Source Error]', msg);
      return res.status(500).json({ error: 'تعذر تجهيز ملف السورس للتحميل حاليًا.' });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
