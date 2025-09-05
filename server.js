const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();
app.use(express.json());
app.use(cors());

// Connect to MongoDB
mongoose.connect(
  process.env.MONGODB_URI || "mongodb://localhost:27017/couplejournal",
  {
    useNewUrlParser: true,
    useUnifiedTopology: true,
  }
);

// Create User Schema
const userSchema = new mongoose.Schema({
  email: { type: String, unique: true },
  password: String,
  name: String,
});

// Create Entry Schema
const entrySchema = new mongoose.Schema({
  text: String,
  author: { type: String, ref: "User" },
  date: { type: Date, default: Date.now },
});

const User = mongoose.model("User", userSchema);
const Entry = mongoose.model("Entry", entrySchema);

// Middleware to check if user is logged in
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) {
    return res.sendStatus(401);
  }

  jwt.verify(
    token,
    process.env.JWT_SECRET || "your-secret-key",
    (err, user) => {
      if (err) {
        return res.sendStatus(403);
      }
      req.user = user;
      next();
    }
  );
};

// Routes
app.post("/api/register", async (req, res) => {
  try {
    const { email, password, name } = req.body;

    // Check if email is yours or your girlfriend's
    const allowedEmails = ["carlosbavon46@gmail.com", "violetmaina005@gmail.com"];
    if (!allowedEmails.includes(email)) {
      return res.status(400).json({ message: "This email is not whitelisted" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({ email, password: hashedPassword, name });
    await user.save();

    res.status(201).json({ message: "User created successfully" });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(400).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign(
      { userId: user._id },
      process.env.JWT_SECRET || "your-secret-key"
    );
    res.json({ token, user: { name: user.name, email: user.email } });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.get("/api/entries", authenticateToken, async (req, res) => {
  try {
    const entries = await Entry.find()
      .populate("author", "name")
      .sort({ date: -1 });
    res.json(entries);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.post("/api/entries", authenticateToken, async (req, res) => {
  try {
    const { text } = req.body;
    const entry = new Entry({ text, author: req.user.userId });
    await entry.save();

    // Populate the author field before sending back
    await entry.populate("author", "name");
    res.status(201).json(entry);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
