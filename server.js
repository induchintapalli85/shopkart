const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

const DEFAULT_PRODUCTS = [
  { id: 1, name: "Nike Sports Shoes", price: 2999, old: 4999, cat: "Footwear", rating: "★★★★☆", off: "40%", img: "https://images.unsplash.com/photo-1542291026-7eec264c27ff?w=700" },
  { id: 2, name: "Smartphone", price: 15999, old: 19999, cat: "Electronics", rating: "★★★★★", off: "20%", img: "https://images.unsplash.com/photo-1511707171634-5f897ff02aa9?w=700" },
  { id: 3, name: "Wireless Headphones", price: 1999, old: 3999, cat: "Electronics", rating: "★★★★★", off: "50%", img: "https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=700" },
  { id: 4, name: "Smart Watch", price: 4999, old: 7999, cat: "Accessories", rating: "★★★★☆", off: "35%", img: "https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=700" },
  { id: 5, name: "Ladies Handbag", price: 1499, old: 2499, cat: "Fashion", rating: "★★★★☆", off: "40%", img: "https://images.unsplash.com/photo-1584917865442-de89df76afd3?w=700" },
  { id: 6, name: "Sunglasses", price: 799, old: 1499, cat: "Accessories", rating: "★★★★☆", off: "45%", img: "https://images.unsplash.com/photo-1511499767150-a48a237f0083?w=700" },
  { id: 7, name: "Men's Jacket", price: 1999, old: 2999, cat: "Fashion", rating: "★★★★★", off: "33%", img: "https://images.unsplash.com/photo-1551028719-00167b16eac5?w=700" },
  { id: 8, name: "Running Shoes", price: 2499, old: 3999, cat: "Footwear", rating: "★★★★☆", off: "38%", img: "https://images.unsplash.com/photo-1460353581641-37baddab0fa2?w=700" },
  { id: 9, name: "Digital Camera", price: 25999, old: 31999, cat: "Electronics", rating: "★★★★★", off: "19%", img: "https://images.unsplash.com/photo-1516035069371-29a1b244cc32?w=700" },
  { id: 10, name: "Ladies Watch", price: 2999, old: 4499, cat: "Accessories", rating: "★★★★☆", off: "33%", img: "https://images.unsplash.com/photo-1524592094714-0f0654e20314?w=700" },
  { id: 11, name: "Casual T-Shirt", price: 699, old: 999, cat: "Fashion", rating: "★★★★☆", off: "30%", img: "https://images.unsplash.com/photo-1521572163474-6864f9cf17ab?w=700" },
  { id: 12, name: "Bluetooth Speaker", price: 1799, old: 2499, cat: "Electronics", rating: "★★★★★", off: "28%", img: "https://images.unsplash.com/photo-1608043152269-423dbba4e7e1?w=700" }
];

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_FILE)) {
    const initial = {
      products: DEFAULT_PRODUCTS,
      users: [],
      sessions: {},
      carts: {},
      orders: []
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), "utf8");
  }
}

function readDb() {
  ensureDb();
  const raw = fs.readFileSync(DB_FILE, "utf8");
  const db = JSON.parse(raw);
  if (!Array.isArray(db.products) || db.products.length === 0) {
    db.products = DEFAULT_PRODUCTS;
  }
  db.users = db.users || [];
  db.sessions = db.sessions || {};
  db.carts = db.carts || {};
  db.orders = db.orders || [];
  return db;
}

function writeDb(db) {
  ensureDb();
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), "utf8");
  fs.renameSync(tmpFile, DB_FILE);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, key] = String(storedHash).split(":");
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, "hex");
  return keyBuf.length === derived.length && crypto.timingSafeEqual(keyBuf, derived);
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body)
  });
  res.end(body);
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", chunk => {
      data += chunk;
      if (data.length > 1024 * 1024) {
        reject(new Error("Payload too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!data.trim()) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function getCartKey(req, db) {
  const authHeader = req.headers["authorization"] || "";
  if (authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    const session = db.sessions[token];
    if (session && session.email) {
      return `user:${session.email.toLowerCase()}`;
    }
  }
  const clientId = String(req.headers["x-client-id"] || "").trim();
  if (clientId && /^[a-zA-Z0-9_-]{4,64}$/.test(clientId)) {
    return `guest:${clientId}`;
  }
  return "guest:default";
}

function getAuthUser(req, db) {
  const authHeader = req.headers["authorization"] || "";
  if (!authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7).trim();
  const session = db.sessions[token];
  if (!session) return null;
  const user = db.users.find(u => u.email.toLowerCase() === session.email.toLowerCase());
  return user ? { name: user.name, email: user.email, token } : null;
}

function buildCartResponse(db, cartKey) {
  const rawItems = db.carts[cartKey] || [];
  const items = [];
  let subtotal = 0;
  let itemCount = 0;

  for (const entry of rawItems) {
    const product = db.products.find(p => p.id === entry.productId);
    if (!product || entry.qty <= 0) continue;
    const total = product.price * entry.qty;
    subtotal += total;
    itemCount += entry.qty;
    items.push({
      ...product,
      qty: entry.qty,
      total
    });
  }

  const delivery = subtotal === 0 || subtotal >= 999 ? 0 : 50;
  const grandTotal = subtotal + delivery;

  return {
    items,
    itemCount,
    subtotal,
    delivery,
    grandTotal
  };
}

function searchAndFilterProducts(products, search, category) {
  let result = [...products];

  if (category && category.toLowerCase() !== "all") {
    const catLower = category.toLowerCase();
    result = result.filter(p => p.cat.toLowerCase() === catLower);
  }

  const query = String(search || "").trim().toLowerCase();
  if (!query) return result;

  const scored = [];
  for (const product of result) {
    const nameLower = product.name.toLowerCase();
    const catLower = product.cat.toLowerCase();

    // Rank exact name > name startsWith > name word/substring match > category match
    let score = 0;
    if (nameLower === query) {
      score = 100;
    } else if (nameLower.startsWith(query)) {
      score = 80;
    } else if (nameLower.includes(query)) {
      score = 60;
    } else {
      const tokens = query.split(/\s+/).filter(Boolean);
      const allTokensInName = tokens.length > 1 && tokens.every(t => nameLower.includes(t));
      if (allTokensInName) {
        score = 50;
      } else if (catLower === query || catLower.includes(query)) {
        score = 30;
      }
    }

    if (score > 0) {
      scored.push({ product, score });
    }
  }

  scored.sort((a, b) => b.score - a.score || a.product.id - b.product.id);
  return scored.map(entry => entry.product);
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon"
};

function serveStatic(reqPath, res) {
  const normalized = reqPath === "/" ? "/index.html" : reqPath;
  const safePath = path.normalize(normalized).replace(/^(\.\.[/\\])+/, "");
  const fullPath = path.join(PUBLIC_DIR, safePath);

  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
    sendJson(res, 404, { error: "Not found" });
    return;
  }

  const ext = path.extname(fullPath).toLowerCase();
  const contentType = MIME_TYPES[ext] || "application/octet-stream";
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, { "Content-Type": contentType });
  res.end(content);
}

async function handleApi(req, res, urlObj) {
  const pathname = urlObj.pathname;
  const method = req.method;

  if (method === "GET" && pathname === "/api/health") {
    return sendJson(res, 200, { status: "ok", timestamp: new Date().toISOString() });
  }

  // PRODUCTS
  if (method === "GET" && pathname === "/api/products") {
    const db = readDb();
    const search = urlObj.searchParams.get("search") || "";
    const category = urlObj.searchParams.get("category") || "All";
    const filtered = searchAndFilterProducts(db.products, search, category);
    return sendJson(res, 200, {
      products: filtered,
      total: filtered.length,
      search,
      category
    });
  }

  // AUTH: REGISTER
  if (method === "POST" && pathname === "/api/auth/register") {
    const body = await parseBody(req);
    const name = String(body.name || "").trim() || "ShopKart Customer";
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return sendJson(res, 400, { error: "Please enter a valid email address." });
    }
    if (password.length < 4) {
      return sendJson(res, 400, { error: "Password must be at least 4 characters." });
    }

    const db = readDb();
    if (db.users.some(u => u.email.toLowerCase() === email)) {
      return sendJson(res, 409, { error: "An account with this email already exists." });
    }

    const user = {
      id: crypto.randomUUID(),
      name,
      email,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    };
    db.users.push(user);

    const token = crypto.randomBytes(24).toString("hex");
    db.sessions[token] = { email, createdAt: new Date().toISOString() };

    // Merge guest cart into user cart if present
    const guestClientId = String(req.headers["x-client-id"] || "").trim();
    if (guestClientId) {
      const guestKey = `guest:${guestClientId}`;
      const userKey = `user:${email}`;
      if (Array.isArray(db.carts[guestKey]) && db.carts[guestKey].length > 0) {
        db.carts[userKey] = db.carts[userKey] || [];
        for (const item of db.carts[guestKey]) {
          const existing = db.carts[userKey].find(x => x.productId === item.productId);
          if (existing) existing.qty += item.qty;
          else db.carts[userKey].push({ ...item });
        }
        delete db.carts[guestKey];
      }
    }

    writeDb(db);
    return sendJson(res, 201, {
      message: "Account registered and logged in successfully!",
      token,
      user: { name: user.name, email: user.email }
    });
  }

  // AUTH: LOGIN
  if (method === "POST" && pathname === "/api/auth/login") {
    const body = await parseBody(req);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!email || !password) {
      return sendJson(res, 400, { error: "Email and password are required." });
    }

    const db = readDb();
    const user = db.users.find(u => u.email.toLowerCase() === email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return sendJson(res, 401, { error: "Invalid email or password." });
    }

    const token = crypto.randomBytes(24).toString("hex");
    db.sessions[token] = { email, createdAt: new Date().toISOString() };

    // Merge guest cart into user cart on login
    const guestClientId = String(req.headers["x-client-id"] || "").trim();
    if (guestClientId) {
      const guestKey = `guest:${guestClientId}`;
      const userKey = `user:${email}`;
      if (Array.isArray(db.carts[guestKey]) && db.carts[guestKey].length > 0) {
        db.carts[userKey] = db.carts[userKey] || [];
        for (const item of db.carts[guestKey]) {
          const existing = db.carts[userKey].find(x => x.productId === item.productId);
          if (existing) existing.qty += item.qty;
          else db.carts[userKey].push({ ...item });
        }
        delete db.carts[guestKey];
      }
    }

    writeDb(db);
    return sendJson(res, 200, {
      message: `Welcome back, ${user.name}!`,
      token,
      user: { name: user.name, email: user.email }
    });
  }

  // AUTH: ME
  if (method === "GET" && pathname === "/api/auth/me") {
    const db = readDb();
    const authUser = getAuthUser(req, db);
    if (!authUser) {
      return sendJson(res, 401, { error: "Not authenticated" });
    }
    return sendJson(res, 200, { user: { name: authUser.name, email: authUser.email } });
  }

  // AUTH: LOGOUT
  if (method === "POST" && pathname === "/api/auth/logout") {
    const db = readDb();
    const authHeader = req.headers["authorization"] || "";
    if (authHeader.startsWith("Bearer ")) {
      const token = authHeader.slice(7).trim();
      delete db.sessions[token];
      writeDb(db);
    }
    return sendJson(res, 200, { message: "Logged out successfully." });
  }

  // CART: GET
  if (method === "GET" && pathname === "/api/cart") {
    const db = readDb();
    const cartKey = getCartKey(req, db);
    return sendJson(res, 200, buildCartResponse(db, cartKey));
  }

  // CART: ADD ITEM
  if (method === "POST" && pathname === "/api/cart") {
    const body = await parseBody(req);
    const productId = Number(body.productId);
    const qty = body.qty === undefined ? 1 : Number(body.qty);

    if (!Number.isInteger(productId) || !Number.isInteger(qty) || qty < 1) {
      return sendJson(res, 400, { error: "Valid productId and positive integer qty are required." });
    }

    const db = readDb();
    const product = db.products.find(p => p.id === productId);
    if (!product) {
      return sendJson(res, 404, { error: "Product not found." });
    }

    const cartKey = getCartKey(req, db);
    db.carts[cartKey] = db.carts[cartKey] || [];
    const existing = db.carts[cartKey].find(item => item.productId === productId);
    if (existing) {
      existing.qty += qty;
    } else {
      db.carts[cartKey].push({ productId, qty });
    }

    writeDb(db);
    return sendJson(res, 200, buildCartResponse(db, cartKey));
  }

  // CART: UPDATE OR DELETE ITEM
  const cartItemMatch = pathname.match(/^\/api\/cart\/(\d+)$/);
  if (cartItemMatch) {
    const productId = Number(cartItemMatch[1]);
    const db = readDb();
    const cartKey = getCartKey(req, db);
    db.carts[cartKey] = db.carts[cartKey] || [];

    if (method === "PATCH") {
      const body = await parseBody(req);
      const item = db.carts[cartKey].find(x => x.productId === productId);
      if (!item) {
        return sendJson(res, 404, { error: "Item not found in cart." });
      }
      if (body.delta !== undefined) {
        item.qty += Number(body.delta);
      } else if (body.qty !== undefined) {
        item.qty = Number(body.qty);
      } else {
        return sendJson(res, 400, { error: "Provide delta or qty." });
      }
      if (item.qty <= 0) {
        db.carts[cartKey] = db.carts[cartKey].filter(x => x.productId !== productId);
      }
      writeDb(db);
      return sendJson(res, 200, buildCartResponse(db, cartKey));
    }

    if (method === "DELETE") {
      db.carts[cartKey] = db.carts[cartKey].filter(x => x.productId !== productId);
      writeDb(db);
      return sendJson(res, 200, buildCartResponse(db, cartKey));
    }
  }

  // ORDERS: PLACE ORDER
  if (method === "POST" && pathname === "/api/orders") {
    const body = await parseBody(req);
    const db = readDb();
    const cartKey = getCartKey(req, db);
    const cartSummary = buildCartResponse(db, cartKey);

    if (cartSummary.items.length === 0) {
      return sendJson(res, 400, { error: "Your cart is empty!" });
    }

    const address = body.address || {};
    const fullName = String(address.fullName || "").trim();
    const mobile = String(address.mobile || "").trim();
    const email = String(address.email || "").trim();
    const pincode = String(address.pincode || "").trim();
    const state = String(address.state || "").trim();
    const city = String(address.city || "").trim();
    const house = String(address.house || "").trim();
    const street = String(address.street || "").trim();
    const landmark = String(address.landmark || "").trim();
    const addressType = String(address.addressType || "Home").trim();
    const paymentMethod = String(body.paymentMethod || "").trim();
    const upiId = String(body.upiId || "").trim();

    if (!fullName || !mobile || !email || !pincode || !state || !city || !house || !street) {
      return sendJson(res, 400, { error: "All required delivery address fields must be filled." });
    }
    if (!/^[6-9][0-9]{9}$/.test(mobile)) {
      return sendJson(res, 400, { error: "Mobile number must be a valid 10-digit Indian number." });
    }
    if (!/^[0-9]{6}$/.test(pincode)) {
      return sendJson(res, 400, { error: "PIN code must be 6 digits." });
    }
    if (!paymentMethod) {
      return sendJson(res, 400, { error: "Please select a payment method." });
    }
    if (paymentMethod === "UPI ID" && !upiId) {
      return sendJson(res, 400, { error: "Please enter a UPI ID." });
    }

    const authUser = getAuthUser(req, db);
    const order = {
      orderId: "SK" + Date.now().toString().slice(-8),
      ownerKey: cartKey,
      userEmail: authUser ? authUser.email : email,
      items: cartSummary.items,
      subtotal: cartSummary.subtotal,
      delivery: cartSummary.delivery,
      grandTotal: cartSummary.grandTotal,
      paymentMethod,
      upiId: paymentMethod === "UPI ID" ? upiId : undefined,
      address: {
        fullName,
        mobile,
        email,
        pincode,
        state,
        city,
        house,
        street,
        landmark,
        addressType
      },
      status: "Confirmed",
      createdAt: new Date().toISOString()
    };

    db.orders.unshift(order);
    db.carts[cartKey] = [];
    writeDb(db);

    return sendJson(res, 201, {
      message: "Order placed successfully!",
      order,
      cart: buildCartResponse(db, cartKey)
    });
  }

  // ORDERS: LIST FOR CURRENT USER / SESSION
  if (method === "GET" && pathname === "/api/orders") {
    const db = readDb();
    const cartKey = getCartKey(req, db);
    const orders = db.orders.filter(o => o.ownerKey === cartKey);
    return sendJson(res, 200, { orders });
  }

  return sendJson(res, 404, { error: "API route not found" });
}

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    if (urlObj.pathname.startsWith("/api/")) {
      await handleApi(req, res, urlObj);
      return;
    }
    serveStatic(urlObj.pathname, res);
  } catch (err) {
    console.error("Request error:", err);
    sendJson(res, 500, { error: err.message || "Internal server error" });
  }
});

ensureDb();
server.listen(PORT, () => {
  console.log(`ShopKart server running at http://localhost:${PORT}`);
});
