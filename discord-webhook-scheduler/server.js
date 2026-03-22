const express = require('express');
const cors = require('cors');
const cron = require('node-cron');
const { v4: uuidv4 } = require('uuid');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Data file path (persists on Railway with volume)
const DATA_FILE = process.env.DATA_PATH || './data/schedules.json';

// Ensure data directory exists
const dataDir = path.dirname(DATA_FILE);
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

// Middleware
app.use(cors());
app.use(express.json());

// In-memory store (loaded from file)
let schedules = [];

// Load schedules from file
function loadSchedules() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const data = fs.readFileSync(DATA_FILE, 'utf8');
      schedules = JSON.parse(data);
      console.log(`Loaded ${schedules.length} scheduled messages`);
    }
  } catch (err) {
    console.error('Error loading schedules:', err);
    schedules = [];
  }
}

// Save schedules to file
function saveSchedules() {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(schedules, null, 2));
  } catch (err) {
    console.error('Error saving schedules:', err);
  }
}

// Process variables in text
function processVariables(text) {
  if (!text) return text;
  
  const now = new Date();
  const day = now.getDate().toString().padStart(2, '0');
  const month = (now.getMonth() + 1).toString().padStart(2, '0');
  const year = now.getFullYear();
  const hours = now.getHours().toString().padStart(2, '0');
  const minutes = now.getMinutes().toString().padStart(2, '0');
  
  const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const months = ['January', 'February', 'March', 'April', 'May', 'June', 
                  'July', 'August', 'September', 'October', 'November', 'December'];
  
  return text
    .replace(/\{date\}/g, `${day}/${month}/${year}`)
    .replace(/\{date_short\}/g, `${day}/${month}`)
    .replace(/\{time\}/g, `${hours}:${minutes}`)
    .replace(/\{datetime\}/g, `${day}/${month}/${year} ${hours}:${minutes}`)
    .replace(/\{day\}/g, days[now.getDay()])
    .replace(/\{month\}/g, months[now.getMonth()])
    .replace(/\{year\}/g, year.toString())
    .replace(/\{random\}/g, Math.floor(Math.random() * 1000).toString());
}

// Send message to Discord webhook
async function sendToDiscord(schedule) {
  const { webhookUrl, content, username, avatarUrl, embed } = schedule;
  
  // Process variables
  const processedContent = processVariables(content);
  
  // Build payload
  const payload = {};
  
  if (processedContent) {
    payload.content = processedContent;
  }
  
  if (username) {
    payload.username = username;
  }
  
  if (avatarUrl) {
    payload.avatar_url = avatarUrl;
  }
  
  if (embed && (embed.title || embed.description)) {
    const embedObj = {
      color: embed.color ? parseInt(embed.color.replace('#', ''), 16) : 5793266
    };
    
    if (embed.title) embedObj.title = processVariables(embed.title);
    if (embed.description) embedObj.description = processVariables(embed.description);
    if (embed.footer) embedObj.footer = { text: processVariables(embed.footer) };
    if (embed.image) embedObj.image = { url: embed.image };
    
    payload.embeds = [embedObj];
  }
  
  try {
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    
    return response.ok;
  } catch (err) {
    console.error('Error sending to Discord:', err);
    return false;
  }
}

// ============ API ROUTES ============

// Health check
app.get('/', (req, res) => {
  res.json({ 
    status: 'ok', 
    schedules: schedules.length,
    time: new Date().toISOString()
  });
});

// Create scheduled message
app.post('/api/schedule', (req, res) => {
  const { 
    webhookUrl, 
    content, 
    username, 
    avatarUrl, 
    embed,
    scheduledTime,  // ISO string
    repeat,         // 'once', 'daily', 'weekly', 'hourly'
    timezone,       // e.g. 'America/New_York'
    userId          // Client-generated ID for filtering
  } = req.body;
  
  // Validate
  if (!webhookUrl || !webhookUrl.includes('discord.com/api/webhooks/')) {
    return res.status(400).json({ error: 'Invalid webhook URL' });
  }
  
  if (!scheduledTime) {
    return res.status(400).json({ error: 'Scheduled time required' });
  }
  
  if (!content && (!embed || (!embed.title && !embed.description))) {
    return res.status(400).json({ error: 'Message content or embed required' });
  }
  
  const schedule = {
    id: uuidv4(),
    webhookUrl,
    content: content || '',
    username: username || '',
    avatarUrl: avatarUrl || '',
    embed: embed || null,
    scheduledTime: new Date(scheduledTime).toISOString(),
    repeat: repeat || 'once',
    timezone: timezone || 'UTC',
    userId: userId || 'anonymous',
    status: 'pending',
    createdAt: new Date().toISOString(),
    lastRun: null,
    runCount: 0
  };
  
  schedules.push(schedule);
  saveSchedules();
  
  console.log(`Created schedule ${schedule.id} for ${schedule.scheduledTime}`);
  
  res.json({ success: true, schedule });
});

// Get schedules for a user
app.get('/api/schedules', (req, res) => {
  const { userId } = req.query;
  
  let userSchedules = schedules;
  if (userId) {
    userSchedules = schedules.filter(s => s.userId === userId);
  }
  
  // Sort by scheduled time
  userSchedules.sort((a, b) => new Date(a.scheduledTime) - new Date(b.scheduledTime));
  
  res.json({ schedules: userSchedules });
});

// Get single schedule
app.get('/api/schedule/:id', (req, res) => {
  const schedule = schedules.find(s => s.id === req.params.id);
  
  if (!schedule) {
    return res.status(404).json({ error: 'Schedule not found' });
  }
  
  res.json({ schedule });
});

// Update schedule
app.put('/api/schedule/:id', (req, res) => {
  const index = schedules.findIndex(s => s.id === req.params.id);
  
  if (index === -1) {
    return res.status(404).json({ error: 'Schedule not found' });
  }
  
  const updates = req.body;
  
  // Don't allow changing certain fields
  delete updates.id;
  delete updates.createdAt;
  delete updates.runCount;
  delete updates.lastRun;
  
  schedules[index] = { ...schedules[index], ...updates };
  saveSchedules();
  
  res.json({ success: true, schedule: schedules[index] });
});

// Delete schedule
app.delete('/api/schedule/:id', (req, res) => {
  const index = schedules.findIndex(s => s.id === req.params.id);
  
  if (index === -1) {
    return res.status(404).json({ error: 'Schedule not found' });
  }
  
  const removed = schedules.splice(index, 1)[0];
  saveSchedules();
  
  console.log(`Deleted schedule ${removed.id}`);
  
  res.json({ success: true });
});

// ============ CRON JOB ============

// Check for due messages every minute
cron.schedule('* * * * *', async () => {
  const now = new Date();
  console.log(`[${now.toISOString()}] Checking schedules...`);
  
  const dueSchedules = schedules.filter(s => {
    if (s.status !== 'pending') return false;
    const scheduledTime = new Date(s.scheduledTime);
    return scheduledTime <= now;
  });
  
  if (dueSchedules.length === 0) {
    return;
  }
  
  console.log(`Found ${dueSchedules.length} due messages`);
  
  for (const schedule of dueSchedules) {
    console.log(`Sending scheduled message ${schedule.id}...`);
    
    const success = await sendToDiscord(schedule);
    
    schedule.lastRun = now.toISOString();
    schedule.runCount++;
    
    if (success) {
      console.log(`✓ Message ${schedule.id} sent successfully`);
      
      if (schedule.repeat === 'once') {
        schedule.status = 'completed';
      } else {
        // Calculate next run time
        const nextTime = new Date(schedule.scheduledTime);
        
        switch (schedule.repeat) {
          case 'hourly':
            nextTime.setHours(nextTime.getHours() + 1);
            break;
          case 'daily':
            nextTime.setDate(nextTime.getDate() + 1);
            break;
          case 'weekly':
            nextTime.setDate(nextTime.getDate() + 7);
            break;
        }
        
        schedule.scheduledTime = nextTime.toISOString();
        console.log(`Next run for ${schedule.id}: ${schedule.scheduledTime}`);
      }
    } else {
      console.log(`✗ Message ${schedule.id} failed`);
      schedule.status = 'failed';
    }
  }
  
  saveSchedules();
});

// ============ START SERVER ============

loadSchedules();

app.listen(PORT, () => {
  console.log(`Scheduler running on port ${PORT}`);
  console.log(`Loaded ${schedules.length} schedules`);
});
