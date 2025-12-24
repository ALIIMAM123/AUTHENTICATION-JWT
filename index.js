import express from 'express';
import userRouter from './routes/user.routes.js';
import db from './db/index.js';
import { eq } from 'drizzle-orm';
import { userSession, usersTable } from './db/schema.js';
import  jwt  from 'jsonwebtoken';

const app = express();
const PORT = process.env.PORT ?? 8000;

// middleware to parse json body
app.use(express.json());

// session based authentication middleware 
app.use(async(req,res,next) => {
    //  Header authorization must be  Bearer <token>
    const tokenHeader = req.headers['authorization'];
    if(!tokenHeader){
      return next();
    }
    if(!tokenHeader.startsWith('Bearer')){
      return  res.status(400).json({message:'authorization header must be Bearer'});
    }

    const token = tokenHeader.split(' ')[1];
    const decode = jwt.verify(token,process.env.JWT_SECRET);
    console.log(decode ,'decode')
    req.user = decode
    next()
})

app.get('/',(req,res) => {
    return res.json({status:'Server is up and running'});
})

app.use('/user',userRouter);

app.listen(PORT,() => console.log(`Server is running on port ${PORT}`));