
'use strict';

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
}

function otpEmail({ code, purpose, appUrl }) {
  const descriptions = {
    verify: [
      'Verify your API Shield account',
      'Use this code to verify your email address.',
    ],
    invite: [
      'Your API Shield team invitation',
      'Use this code to verify your email and join the API Shield team.',
    ],
    reset: [
      'Reset your API Shield password',
      'Use this code to reset your API Shield password.',
    ],
  };

  const [title, description] = descriptions[purpose] || descriptions.verify;
  const safeUrl = escapeHtml(appUrl);
  const safeCode = escapeHtml(code);

  return {
    subject: title,
    text: `${description}\n\nYour verification code is ${code}. It expires in 10 minutes.\n\n${appUrl}`,
    html: `<!doctype html>
<html>
<body style="margin:0;background:#f7f8fc;font-family:Arial,sans-serif;color:#1f2937">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 12px">
<tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background:#fff;border:1px solid #e5e7ef;border-radius:12px">
<tr><td style="padding:32px">
<h1 style="font-size:22px;margin:0 0 16px;color:#4f5bd5">API Shield</h1>
<h2 style="font-size:18px;margin:0 0 12px">${escapeHtml(title)}</h2>
<p style="font-size:14px;line-height:1.6">${escapeHtml(description)}</p>
<div style="font-size:30px;font-weight:700;letter-spacing:8px;text-align:center;padding:18px;background:#eef0fd;border-radius:8px">${safeCode}</div>
<p style="font-size:13px;color:#5b6475">This code expires in 10 minutes and can only be used once.</p>
<p style="font-size:13px"><a href="${safeUrl}" style="color:#4f5bd5">Open API Shield</a></p>
<p style="font-size:12px;color:#5b6475">If you did not request this message, you can ignore it.</p>
</td></tr></table></td></tr></table>
</body>
</html>`,
  };
}

function emailDeliveryError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function createEmailSender(config) {
  const scriptUrl = String(config.googleAppsScriptUrl || '').trim();
  const secret = String(config.apiShieldSecret || '').trim();

  const configured = Boolean(scriptUrl && secret);

  async function send(to, message) {
    if (!configured) {
      if (config.nodeEnv === 'development') {
        if (message.code) {
          console.log(`[DEV MAIL] To: ${to} | OTP: ${message.code}`);
        } else {
          console.warn(`[DEV MAIL] Google Apps Script is not configured. Email to ${to} was not sent.`);
        }
        return;
      }

      throw emailDeliveryError('EMAIL_CONFIG_MISSING', 'Google Apps Script email configuration is missing.');
    }

    const response = await fetch(scriptUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        secret,
        to,
        subject: message.subject,
        text: message.text,
        html: message.html || message.text,
      }),
      signal: AbortSignal.timeout(20000),
    });

    if (!response.ok) {
      throw emailDeliveryError(
        `EMAIL_SERVICE_HTTP_${response.status}`,
        `Email service returned HTTP ${response.status}.`
      );
    }

    let result;
    try {
      result = await response.json();
    } catch {
      throw emailDeliveryError('EMAIL_SERVICE_INVALID_RESPONSE', 'Email service returned invalid JSON.');
    }

    if (!result || result.success !== true) {
      throw emailDeliveryError('EMAIL_SERVICE_REJECTED', 'Email service rejected delivery.');
    }
  }

  return {
    configured,

    async sendOtp({ to, code, purpose = 'verify' }) {
      const template = otpEmail({
        code,
        purpose,
        appUrl: config.appUrl,
      });

      await send(to, {
        ...template,
        code,
      });
    },

    async sendPasswordChanged(to) {
      await send(to, {
        subject: 'Your API Shield password was changed',
        text: 'Your API Shield password was changed. If you did not make this change, contact the owner immediately.',
        html: '<!doctype html><html><body style="font-family:Arial,sans-serif;color:#1f2937"><h1 style="color:#4f5bd5">API Shield</h1><p>Your password was changed successfully.</p><p>If you did not make this change, contact the owner immediately.</p></body></html>',
      });
    },
  };
}

module.exports = {
  createEmailSender,
  otpEmail,
};
