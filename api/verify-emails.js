const dns = require('dns');
const { promisify } = require('util');

const resolveMx = promisify(dns.resolveMx);

// Disposable email domains blocklist (top ~200)
const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com','guerrillamail.com','tempmail.com','throwaway.email','yopmail.com',
  'sharklasers.com','guerrillamailblock.com','grr.la','guerrillamail.info','guerrillamail.net',
  'guerrillamail.org','guerrillamail.de','trashmail.com','trashmail.me','trashmail.net',
  'dispostable.com','maildrop.cc','mailnesia.com','tempail.com','tempr.email',
  'temp-mail.org','temp-mail.io','fakeinbox.com','mailcatch.com','mailexpire.com',
  'mailforspam.com','mailhazard.com','mailhazard.us','mailmoat.com','mailnull.com',
  'mailshell.com','mailsiphon.com','mailslurp.com','mailtemp.info','mailzilla.com',
  'nomail.xl.cx','nowmymail.com','spambox.us','spamfree24.org','spamgourmet.com',
  'spamhole.com','spamslicer.com','spamspot.com','tempinbox.com','tempomail.fr',
  'temporaryemail.net','temporaryforwarding.com','temporaryinbox.com','temporarymailaddress.com',
  'thankdog.com','thisisnotmyrealemail.com','trashmailer.com','trbvm.com','uggsrock.com',
  'wegwerfmail.de','wegwerfmail.net','wh4f.org','whyspam.me','wuzup.net',
  'yapped.net','jetable.org','nospam.ze.tc','kurzepost.de','objectmail.com',
  'proxymail.eu','rcpt.at','trash-mail.at','trashmail.at','trashmail.io',
  'trashmail.org','twinmail.de','despammed.com','devnullmail.com','discard.email',
  'discardmail.com','discardmail.de','emailigo.de','emailisvalid.com','emailresort.com',
  'emailtemporario.com.br','ethicode.co.uk','gishpuppy.com','haltospam.com',
  'harakirimail.com','hidemail.de','incognitomail.org','kasmail.com','keepmymail.com',
  'killermail.com','klassmaster.com','klassmaster.net','klzlk.com','koszmail.pl',
  'mailblocks.com','mailimate.com','mailme.ir','mailme.lv','mailmetrash.com',
  'mailnator.com','mailnull.com','mailorg.org','mailpick.biz','mailrock.biz',
  'mailscrap.com','meltmail.com','mintemail.com','misterpinball.de','mmmmail.com',
  'mobi.web.id','mobileninja.co.uk','moneypipe.net','msa.minsmail.com','mt2015.com',
  'mx0.wwwnew.eu','my10minutemail.com','mypartyclip.de','myphantom.com','myspaceinc.com',
  'myspaceinc.net','myspaceinc.org','myspacepimpedup.com','mytrashmail.com','neomailbox.com',
  'nepwk.com','nervmich.net','nervtansen.de','netmails.com','netmails.net',
  'netzidiot.de','neverbox.com','no-spam.ws','nobulk.com','noclickemail.com',
  'nogmailspam.info','nomail.pw','nomail.xl.cx','nomail2me.com','nomorespamemails.com',
  'nonspam.eu','nonspammer.de','noref.in','nospam.wins.com.br','nospam4.us',
  'nospamfor.us','nospamthanks.info','nothingtoseehere.ca','nowmymail.com',
  'objectmail.com','obobbo.com','odnorazovoe.ru','oneoffemail.com','onewaymail.com',
  'oopi.org','ordinaryamerican.net','owlpic.com','pancakemail.com','pimpedupmyspace.com',
  'pisem.net','pjjkp.com','plexolan.de','poczta.onet.pl','politikerclub.de',
  'poofy.org','pookmail.com','privacy.net','prtnx.com','putthisinyouremail.com',
  'qq.com','quickinbox.com','rcpt.at','reallymymail.com','recode.me',
  'recursor.net','reliable-mail.com','rhyta.com','rklips.com','rmqkr.net',
  'royal.net','rppkn.com','rtrtr.com','s0ny.net','safe-mail.net',
  'safersignup.de','safetymail.info','safetypost.de','sandelf.de','saynotospams.com',
  'scatmail.com','schafmail.de','schemail.com','selfdestructingmail.com','sendspamhere.com',
  'shiftmail.com','shitmail.me','shortmail.net','sibmail.com','skeefmail.com',
  'slaskpost.se','slipry.net','slopsbox.com','slowslow.de','slutty.horse',
  'sly.io','smashmail.de','smellfear.com','smellrear.com','snakemail.com',
  'sneakemail.com','sneakymail.de','snkmail.com','sofimail.com','sofort-mail.de',
  'softpls.asia','sogetthis.com','sohu.com','solvemail.info','soodonims.com',
  'spam.la','spam.su','spam4.me','spamavert.com','spambob.com','spambob.net',
  'spambob.org','spambog.com','spambog.de','spambog.ru','spamcannon.com',
  'spamcannon.net','spamcero.com','spamcon.org','spamcorptastic.com','spamcowboy.com',
  '10minutemail.com','guerrillamail.biz','binkmail.com','bobmail.info','chammy.info',
  'devnullmail.com','emailwarden.com','getairmail.com','filzmail.com','inboxalias.com',
  'mailinator.net','mailinator.org','mailtothis.com','meltmail.com','spaml.com',
]);

// Common domains for typo detection
const COMMON_DOMAINS = [
  'gmail.com','yahoo.com','hotmail.com','outlook.com','aol.com',
  'icloud.com','mail.com','protonmail.com','zoho.com','yandex.com',
  'live.com','msn.com','comcast.net','att.net','verizon.net',
  'me.com','mac.com','sbcglobal.net','bellsouth.net','cox.net',
];

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i-1] === b[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j], dp[i][j-1], dp[i-1][j-1]);
    }
  }
  return dp[m][n];
}

const COMMON_DOMAINS_SET = new Set(COMMON_DOMAINS);

function suggestDomain(domain) {
  const d = domain.toLowerCase();
  // If domain is already a known common domain, no typo
  if (COMMON_DOMAINS_SET.has(d)) return null;

  let best = null, bestDist = Infinity;
  for (const common of COMMON_DOMAINS) {
    const dist = levenshtein(d, common);
    if (dist > 0 && dist <= 2 && dist < bestDist) {
      bestDist = dist;
      best = common;
    }
  }
  return best;
}

function validateSyntax(email) {
  const re = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  return re.test(email);
}

async function checkMx(domain) {
  try {
    const records = await resolveMx(domain);
    return records && records.length > 0 ? records : null;
  } catch {
    return null;
  }
}

async function verifyEmail(email) {
  const trimmed = email.trim().toLowerCase();

  // 1. Syntax check
  if (!validateSyntax(trimmed)) {
    return { email: trimmed, status: 'invalid', reason: 'Invalid email format' };
  }

  const [local, domain] = trimmed.split('@');
  if (!domain) {
    return { email: trimmed, status: 'invalid', reason: 'Missing domain' };
  }

  // 2. Typo suggestion
  const suggestion = suggestDomain(domain);
  if (suggestion) {
    return {
      email: trimmed,
      status: 'typo',
      reason: `Did you mean ${local}@${suggestion}?`,
      suggestion: `${local}@${suggestion}`
    };
  }

  // 3. Disposable domain check
  if (DISPOSABLE_DOMAINS.has(domain)) {
    return { email: trimmed, status: 'risky', reason: 'Disposable/temporary email domain' };
  }

  // 4. DNS MX lookup
  try {
    const mx = await checkMx(domain);
    if (mx) {
      return {
        email: trimmed,
        status: 'valid',
        reason: `MX records found (${mx[0].exchange})`,
        mx: mx.map(r => r.exchange)
      };
    } else {
      return { email: trimmed, status: 'invalid', reason: 'No MX records — domain cannot receive email' };
    }
  } catch {
    return { email: trimmed, status: 'unknown', reason: 'DNS lookup failed — could not verify domain' };
  }
}

module.exports = async function handler(req, res) {
  // CORS
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { emails } = req.body;

  if (!emails || !Array.isArray(emails)) {
    return res.status(400).json({ error: 'Missing emails array in request body' });
  }

  // Process in batches of 20 for DNS concurrency
  const results = [];
  const batchSize = 20;

  for (let i = 0; i < emails.length; i += batchSize) {
    const batch = emails.slice(i, i + batchSize);
    const batchResults = await Promise.all(batch.map(verifyEmail));
    results.push(...batchResults);
  }

  const summary = {
    total: results.length,
    valid: results.filter(r => r.status === 'valid').length,
    invalid: results.filter(r => r.status === 'invalid').length,
    risky: results.filter(r => r.status === 'risky').length,
    typo: results.filter(r => r.status === 'typo').length,
    unknown: results.filter(r => r.status === 'unknown').length,
  };

  return res.status(200).json({ results, summary });
};
