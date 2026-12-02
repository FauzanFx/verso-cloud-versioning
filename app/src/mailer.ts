import nodemailer from 'nodemailer';

const SMTP_HOST = process.env.SMTP_HOST || 'host.docker.internal';
const SMTP_PORT = Number(process.env.SMTP_PORT || 25);
const MAIL_FROM = process.env.MAIL_FROM || 'Verso Cloud <noreply@verso.local>';

const transporter = nodemailer.createTransport({
  host: SMTP_HOST,
  port: SMTP_PORT,
  secure: false,
  ignoreTLS: true,
  connectionTimeout: 3000,
  greetingTimeout: 3000,
});

export function sendNotificationEmailAsync(params: {
  to: string;
  subject: string;
  title: string;
  bodyHtml: string;
}): void {
  setImmediate(async () => {
    try {
      await transporter.sendMail({
        from: MAIL_FROM,
        to: params.to,
        subject: `[Verso] ${params.subject}`,
        html: `
          <div style="font-family: 'Segoe UI', Arial, sans-serif; max-width: 560px; margin: 0 auto; border: 1px solid #e5e7eb; border-radius: 12px; overflow: hidden;">
            <div style="background: #4B3F97; color: #ffffff; padding: 18px 24px;">
              <h2 style="margin: 0; font-size: 18px;">Verso Cloud Notification</h2>
              <p style="margin: 4px 0 0; font-size: 12px; opacity: 0.85;">Automated SMTP Alert via Postfix MTA (mail.verso.local)</p>
            </div>
            <div style="padding: 22px 24px; color: #1f2937; font-size: 14px; line-height: 1.6;">
              <h3 style="margin-top: 0; color: #3B336A;">${params.title}</h3>
              ${params.bodyHtml}
              <hr style="border: none; border-top: 1px solid #e5e7eb; margin: 20px 0;" />
              <p style="font-size: 11px; color: #6b7280; margin: 0;">
                Dikirim otomatis oleh Verso Cloud Service • Waktu server: ${new Date().toISOString()}
              </p>
            </div>
          </div>
        `,
      });
    } catch (err: any) {
      // Non-blocking: kegagalan mail server tidak pernah mengganggu jalannya aplikasi Verso
      console.warn('[MailerAsyncWarning]', err?.message || err);
    }
  });
}
