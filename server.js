require("dotenv").config();
const express = require("express");

const app = express();
app.use(express.json({ limit: "10mb" }));
app.use(express.static("public"));

let model = null;
try {
  if (process.env.GEMINI_API_KEY) {
    const { GoogleGenerativeAI } = require("@google/generative-ai");
    model = new GoogleGenerativeAI(process.env.GEMINI_API_KEY).getGenerativeModel({
      model: "gemini-2.5-flash",
      generationConfig: { responseMimeType: "application/json" },
    });
  }
} catch (e) {}

const PROMPT = `You are Scam Check, an assistant protecting non-tech-savvy people in India from scams.
Analyze the message below. Reply ONLY with JSON:
{"verdict":"SCAM"|"SUSPICIOUS"|"SAFE","scam_type":"short name","explanation":"1-2 very simple sentences","red_flags":["2 to 4 short reasons"],"what_to_do":["3 simple steps"]}
Facts: Real police, CBI, courts or banks NEVER ask for money, OTP or PIN. "Digital arrest" does not exist in Indian law. Cyber crime helpline is 1930; report at cybercrime.gov.in. If SCAM or SUSPICIOUS, include calling 1930 in what_to_do. Use simple English.`;

const RULES = [
  { type: "Digital Arrest / Fake Police", w: 5, re: /digital arrest|cbi|police|narcotics|customs|arrest warrant|illegal items|court|enforcement directorate/i, flag: "Claims to be police, CBI or a court. Real officers never arrest anyone over a video call." },
  { type: "Fake KYC / Bank Scam", w: 4, re: /kyc|account (will be )?(blocked|suspended|closed)|bank|debit card|credit card|pan card/i, flag: "Says your bank account or KYC will be blocked. Banks do not ask for this by message." },
  { type: "OTP / PIN Theft", w: 5, re: /\botp\b|\bpin\b|cvv|password|verification code/i, flag: "Asks for an OTP, PIN or password. Never share these with anyone." },
  { type: "Courier / Parcel Scam", w: 3, re: /parcel|courier|fedex|dhl|package|customs duty|delivery/i, flag: "Talks about a parcel or courier problem that you did not expect." },
  { type: "Job / Investment Scam", w: 4, re: /work from home|earn rs|earn \u20b9|per day|registration fee|guaranteed (return|profit)|double your|crypto|trading tips|part.?time job|investment/i, flag: "Promises easy money or asks you to pay a fee first." },
  { type: "Money Demand", w: 4, re: /transfer|send money|pay now|rs\.? ?\d|\u20b9 ?\d|upi|fee|fine|penalty|deposit/i, flag: "Asks you to send or transfer money." },
  { type: "Pressure Tactics", w: 3, re: /urgent|immediately|today|within \d+ (hour|minute)|last chance|limited (seats|time)|act now|expire/i, flag: "Creates urgency so you do not have time to think." },
  { type: "Secrecy", w: 4, re: /do not tell|don't tell|keep (this )?secret|stay on (the )?(video )?call|do not disconnect|confidential/i, flag: "Tells you to keep it secret or stay on the call. Scammers isolate victims." },
  { type: "Suspicious Link", w: 4, re: /https?:\/\/\S+|bit\.ly|tinyurl|\.xyz|\.top|\.click|apk\b|install (the )?app/i, flag: "Contains a link or app to install. Do not click links from unknown senders." },
  { type: "Prize / Lottery", w: 4, re: /lottery|you have won|prize|lucky draw|gift card|congratulations/i, flag: "Says you won something. Real prizes do not ask you to pay first." },
];

function ruleCheck(text) {
  let score = 0, flags = [], types = [];
  for (const r of RULES) {
    if (r.re.test(text)) { score += r.w; flags.push(r.flag); types.push(r.type); }
  }
  let verdict = score >= 8 ? "SCAM" : score >= 4 ? "SUSPICIOUS" : "SAFE";
  const base = [
    "Do not reply, click any link, or share any OTP or money.",
    "Call the cyber crime helpline 1930 or report at cybercrime.gov.in.",
    "Tell a family member before you do anything.",
  ];
  if (verdict === "SAFE") {
    return { verdict, scam_type: "None", explanation: "We did not find common scam warning signs in this message. Stay careful with unknown senders.",
      red_flags: ["No urgent threats, money demands or OTP requests found."],
      what_to_do: ["If you still feel unsure, call the sender on a number you already trust.", "Never share OTP, PIN or passwords.", "You can call 1930 any time to ask for help."] };
  }
  return {
    verdict, scam_type: types[0] || "Possible Scam",
    explanation: verdict === "SCAM"
      ? "This message has several classic scam signs. Do not respond and do not send money or share any code."
      : "This message has some scam warning signs. Be careful and check with someone you trust before acting.",
    red_flags: flags.slice(0, 4), what_to_do: base,
  };
}

app.post("/api/check", async (req, res) => {
  const { text, image, mimeType } = req.body;
  if (!text && !image) return res.status(400).json({ error: "Please paste a message or upload a screenshot." });
  if (model) {
    try {
      const parts = [{ text: PROMPT }];
      if (text) parts.push({ text: "Message to check:\n" + text });
      if (image) parts.push({ inlineData: { data: image, mimeType: mimeType || "image/png" } });
      const result = await model.generateContent(parts);
      return res.json(JSON.parse(result.response.text()));
    } catch (err) {
      console.error("Gemini failed, using rules:", String(err.message).slice(0, 120));
    }
  }
  if (!text) return res.status(400).json({ error: "Screenshot check needs AI. Please paste the message text instead." });
  res.json(ruleCheck(text));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log("Running on http://localhost:" + PORT));