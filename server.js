const express = require('express');
const app = express();
const port = 3000;
const path = require('path');
const multer = require('multer');
const fs = require('fs'); // Módulo nativo para manipulação de pastas
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'); // ATIVIDADE 5: JWT
require('dotenv').config();          // ATIVIDADE 5: dotenv para ler o JWT_SECRET

// valores padrão caso falte no .env (para desenvolvimento)
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

app.use(express.static(path.join(__dirname, 'public')));

app.use(express.json());

// modelo em memória (Atv 4)
const { addUser, findByUsername, listUsers } = require('./models/userModel');

// Função para criar o diretório de upload, se ele não existir.
const createUploadDirectory = (dir) => {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
    console.log(`Diretório ${dir} criado automaticamente.`);
  }
};

// Função para validar o tipo de arquivo (fileFilter)
// Permite apenas JPG ou PNG.
const fileFilter = (req, file, cb) => {
  if (file.mimetype === 'image/jpeg' || file.mimetype === 'image/png') {
    cb(null, true);
  } else {
    cb(new Error('Tipo de arquivo inválido. Apenas JPG e PNG são permitidos.'), false);
  }
};

const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5MB em bytes

app.get('/', (req, res) => {
  res.send('Servidor funcionando (upload e cadastro)');
});


const storage = multer.diskStorage({
  destination: function (req, file, cd) {
    const uploadDiretorio = 'uploads/';
    createUploadDirectory(uploadDiretorio); // <--- Chamada para verificar/criar pasta
    cd(null, uploadDiretorio); // <--- Usa a constante local 'uploadDir'
  },
  filename: function (req, file, cd) {
    cd(null, Date.now() + path.extname(file.originalname));
  },
});

const upload = multer({
  storage: storage,
  fileFilter: fileFilter, // <--- Aplica o filtro de tipo
  limits: {          // <--- Aplica os limites de tamanho e quantidade
    fileSize: MAX_FILE_SIZE,
    files: 10, // [ALTERAÇÃO MINHA] permite até 10 arquivos
  },
});

// ATIVIDADE 5: MIDDLEWARE PARA VERIFICAR TOKEN JWT
function verificarToken(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader) {
    return res.status(401).json({ message: 'Token não fornecido.' });
  }

  const [tipo, token] = authHeader.split(' ');

  if (tipo !== 'Bearer' || !token) {
    return res.status(401).json({ message: 'Formato de token inválido.' });
  }

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      console.error('Erro ao verificar token:', err.message);
      return res.status(403).json({ message: 'Token inválido ou expirado.' });
    }

    // anexa o id do usuário no request para uso nas rotas protegidas
    req.userId = decoded.userId;
    next();
  });
}

// ATIVIDADE 5: LOGIN DE USUÁRIO COM JWT
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (!username || !password) {
      return res.status(400).json({ message: 'username e password são obrigatórios.' });
    }

    const user = findByUsername(username);
    if (!user) {
      return res.status(401).json({ message: 'Credenciais inválidas.' });
    }

    const senhaConfere = await bcrypt.compare(password, user.passwordHash);
    if (!senhaConfere) {
      return res.status(401).json({ message: 'Credenciais inválidas.' });
    }

    const token = jwt.sign(
      { userId: user.id },      // payload com o id do usuário
      JWT_SECRET,               // segredo do .env
      { expiresIn: JWT_EXPIRES_IN } // tempo de expiração (ex: '1h')
    );

    return res.status(200).json({ token });
  } catch (e) {
    console.error('Erro no /login:', e);
    return res.status(500).json({ message: 'Erro interno ao fazer login.' });
  }
});

// ROTA DE UPLOAD PROTEGIDA PELO JWT
app.post('/upload', verificarToken, (req, res) => {
  // [ALTERAÇÃO MINHA] single -> array('meusArquivos', 10)
  console.log('Upload realizado pelo usuário ID:', req.userId); // ATIVIDADE 5: prova que o middleware funcionou

  upload.array('meusArquivos', 10)(req, res, function (err) { // Chama 'upload.array' (Middleware) e passa uma função de callback (err)
    if (err instanceof multer.MulterError) { // Verifica se o erro é uma instância de erro do Multer (limits)
      return res.status(400).send({ 
        message: `Erro do Multer: ${err.code}.`,
        detail: 'Verifique o tamanho ou a quantidade de arquivos.',
      });
    }
    if (err) {
      return res.status(400).send({ message: err.message });
    }

    // [ALTERAÇÃO MINHA] Ajuste de single -> múltiplos
    const files = req.files || [];
    if (!files.length) {
      return res.status(400).send('Nenhum arquivo enviado');
    }

   // [ALTERAÇÃO MINHA] Resposta listando todos os arquivos enviados
    const arquivos = files.map((file) => ({
      nomeOriginal: file.originalname,
      nomeSalvo: file.filename,
      tipo: file.mimetype,
      tamanho: file.size,
    }));

    return res.status(201).send({
      message: `Enviado(s) ${arquivos.length} arquivo(s) com sucesso`,
      arquivos,
    });
  });
});

// ATIVIDADE 4: CADASTRO DE USUÁRIO COM BCRYPT 
app.post('/register', async (req, res) => {
  try {
    const { username, email, password } = req.body || {};

    if (!username || !email || !password) {
      return res
        .status(400)
        .json({ message: 'username, email e password são obrigatórios.' });
    }

    // verifica duplicidade por username
    const existente = findByUsername(username);
    if (existente) {
      return res.status(400).json({ message: 'Usuário já existe.' });
    }

    // gera o hash da senha
    const passwordHash = await bcrypt.hash(password, 10);

    const novo = addUser({ username, email, passwordHash });

    // retorna sem expor o hash
    return res.status(201).json({
      message: 'Usuário cadastrado com sucesso.',
      user: { id: novo.id, username: novo.username, email: novo.email },
    });
  } catch (e) {
    console.error('Erro no /register:', e);
    return res.status(500).json({ message: 'Erro interno ao cadastrar usuário.' });
  }
});

// rota de debug para ver usuários (sem hash)
app.get('/_debug/users', (req, res) => {
  return res.json(listUsers());
});

app.listen(port, () => {
  console.log(`Servidor esta rodando na porta: ${port}`);
});
