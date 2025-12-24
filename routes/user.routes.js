import express from 'express';
import db from '../db/index.js';
import {usersTable,userSession} from '../db/schema.js';
import { eq } from 'drizzle-orm';
import { randomBytes,createHmac  } from 'node:crypto';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';

const router = express.Router();

router.patch('/' ,async(req,res) => {
  const user = req.user
  console.log(user ,'user from token');

  if(!user){
    return res.status(401).json({
      message:'You are not logged in'
    })
  }
  const {name} = req.body;
  await db.update(usersTable).set({name}).where(eq(usersTable.id , user.id))
  return  res.json({status:'name updated successfully'})
})

router.get('/',async (req,res) => {        // return current logged in  user
    const tokenUser = req.user;
     if(!tokenUser){
    return res.status(401).json({
      message:'You are not logged in'
    })
   }
    const [user] = await db
    .select({
      id: usersTable.id,
      name: usersTable.name,
      email: usersTable.email
    })
    .from(usersTable)
    .where(eq(usersTable.id, tokenUser.id));

  return res.json({ user });

})

router.post('/signup',async(req,res) => {
     const {name,email,password} = req.body;
      const [existingUser] = await db
      .select({email:usersTable.email})
      .from(usersTable)
      .where((table) => eq(table.email, email));
       console.log(existingUser ,'existing user');
      if(existingUser){
        // console.log(existingUser ,'existing user');
        return res.status(400).json({message:'User already exists'});
      }

      const salt = randomBytes(256).toString('hex');
      const hashedPassword = createHmac('sha256', salt).update(password).digest('hex');


     const [user] = await db.insert(usersTable).values({
        name,
        email,
        password: hashedPassword,
        salt:salt

      }).returning({
        id:usersTable.id,
      })

      return res.status(201).json({status:'success', data:{userId:user.id}
})

})
router.post('/login',async (req,res) => {
    const {email,password} = req.body;
    const [existingUser] = await db.
    select(
    {
    id:usersTable.id,
    name: usersTable.name,
    email: usersTable.email,
    password: usersTable.password,
    salt: usersTable.salt
   }
  )
    .from(usersTable)
    .where((table) => eq(table.email, email));

    if(!existingUser){
        return res.status(400).json({message:`user with email ${email} does not exist`});
    }
    const salt = existingUser.salt;
    const hashedPassword = createHmac('sha256', salt).update(password).digest('hex');
     if(hashedPassword !== existingUser.password){
        return res.status(400).json({message:'Invalid password'});
     }               
    //  Generate a session for a user  
      //  const [session] = await db.insert(userSession).values({
      //   userId:existingUser.id
      //  }).returning({
      //   id:userSession.id
      //  })

      // Generate payload for JWT
      const payload = {
        id:existingUser.id,
        email:existingUser.email,
        name:existingUser.name
      }

      const  token = jwt.sign(payload,process.env.JWT_SECRET,{
        expiresIn:'1h'
      });
    
     return res.status(200).json({status:'login successful' , token:token});
})

export default router;