const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const dotenv = require('dotenv');
const bcrypt = require('bcrypt');
const jwt = require("jsonwebtoken");

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

const port = process.env.PORT || 5000;


const connection = mysql.createConnection({
    host: process.env.HOST,
    user: process.env.DB_USER,
    password: process.env.PASSWORD,
    database: process.env.DB_NAME
});

connection.connect((err) => {
    if (err) throw err;
    console.log("Database connected successfully");
});

const verifyToken =(req , res , next) =>{
    const header = req.header['authorization'];
    if(!header) res.status(401).json({message:"invailed token"})

        const token = header.split("")[1];
        jwt.verify()
}

const verifyToken = (req, res, next) => {
    const header = req.headers["authorization"];

    if (!header) {
        return res.status(401).json({ message: "No token provided" });
    }

    const token = header.split(" ")[1];

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ message: "Invalid token" });
        }

        req.user = user;
        next();
    });
};


app.post("/create", async (req, res) => {
    const { username, password, email } = req.body;

    const salt = await bcrypt.genSalt(10);
    const hashPassword = await bcrypt.hash(password, salt);

    const sql = "INSERT INTO users (username, password, email) VALUES (?, ?, ?)";

    connection.query(sql, [username, hashPassword, email], (err) => {
        if (err) return res.status(500).send("Failed to insert data");

        res.send("User registered successfully");
    });
});




app.post("/userlog" , (req ,res)=>{
    const {username , password} =req.body;
    const sql= "SELECT * FROM users WHERE username=?";
    connection.query(sql ,[username] , async (err , result)=>{
        if(err) return res.status(500).json({message:"something went wrong"})
            if(result.length===0) {
                res.status(401).json({message:"user not found"})
            }
            const user=result[0];
            const match= await bcrypt.compare(password , user.password)
            if(!match){ res.status(401).json({message:"wrong password"})
            }
        const token= jwt.sign(
            {id:user.id , username:user.username},
            process.env.JWT_SECRET,
            {expiresIn:"1h"}
        );
        res.status(201).json(
            {message:"login seccussfull", token:token}
        )
    })
})

app.get("/select", verifyToken, (req, res) => {
    const sql = "SELECT * FROM users";

    connection.query(sql, (err, result) => {
        if (err) return res.status(500).send("Failed to get data");

        res.send(result);
    });
});


app.get("/user/:id", verifyToken, (req, res) => {
    const id = req.params.id;

    const sql = "SELECT * FROM users WHERE id=?";

    connection.query(sql, [id], (err, result) => {
        if (err) return res.status(500).send("Failed");

        res.send(result);
    });
});


app.delete("/delete/:id", verifyToken, (req, res) => {
    const id = req.params.id;

    const sql = "DELETE FROM users WHERE id=?";

    connection.query(sql, [id], (err) => {
        if (err) return res.status(500).json({ message: "Failed to delete" });

        res.status(200).json({ message: "Deleted successfully" });
    });
});


app.put("/update/:id", verifyToken, async (req, res) => {
    const id = req.params.id;
    const { username, password, email } = req.body;

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const sql = "UPDATE users SET username=?, password=?, email=? WHERE id=?";

    connection.query(
        sql,
        [username, hashedPassword, email, id],
        (err) => {
            if (err) return res.status(500).send("Failed to update");

            res.send("Updated successfully");
        }
    );
});

app.post("/login", (req, res) => {
    res.send("Login route working");
});

app.listen(port, () => {
    console.log(`Server running on port ${port}`);
});