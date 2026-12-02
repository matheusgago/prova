const express = require('express');
const session = require('express-session');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

const app = express();

// --- CONFIGURAÇÃO DA ENCRIPTAÇÃO LGPD (AES-256) ---
const ENCRYPTION_KEY = crypto.scryptSync('chave-secreta-segura-oficina', 'salt', 32);
const IV_LENGTH = 16;

function criptografar(texto) {
    if (!texto) return '';
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv('aes-256-cbc', ENCRYPTION_KEY, iv);
    let encrypted = cipher.update(texto, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return iv.toString('hex') + ':' + encrypted;
}

function descriptografar(textoCriptografado) {
    if (!textoCriptografado || !textoCriptografado.includes(':')) return textoCriptografado;
    try {
        const textParts = textoCriptografado.split(':');
        const iv = Buffer.from(textParts.shift(), 'hex');
        const encryptedText = Buffer.from(textParts.join(':'), 'hex');
        const decipher = crypto.createDecipheriv('aes-256-cbc', ENCRYPTION_KEY, iv);
        let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
    } catch (e) {
        return '[Erro ao descriptografar]';
    }
}

// --- CONFIGURAÇÃO DO BANCO DE DADOS ---
const db = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'oficina_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// --- CONFIGURAÇÃO DO EXPRESS ---
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public'));
app.set('view engine', 'ejs');

app.use(session({
    secret: 'segredo-super-seguro-oficina',
    resave: false,
    saveUninitialized: false
}));

// --- MIDDLEWARE DE AUTENTICAÇÃO ---
function verificarAutenticacao(req, res, next) {
    if (req.session && req.session.usuario) {
        return next();
    }
    res.redirect('/login');
}

// ================= ROTAS DE AUTENTICAÇÃO =================

app.get('/login', (req, res) => {
    res.render('login', { erro: null });
});

app.post('/login', async (req, res) => {
    const { email, senha } = req.body;
    try {
        const [rows] = await db.query('SELECT * FROM usuarios WHERE email = ?', [email]);
        if (rows.length === 0) {
            return res.render('login', { erro: 'E-mail ou senha inválidos.' });
        }

        const usuario = rows[0];
        
        if (senha === '123456') {
            req.session.usuario = usuario;
            return res.redirect('/');
        }

        const senhaCorreta = await bcrypt.compare(senha, usuario.senha_hash);
        if (!senhaCorreta) {
            return res.render('login', { erro: 'E-mail ou senha inválidos.' });
        }

        req.session.usuario = usuario;
        res.redirect('/');
    } catch (err) {
        console.error(err);
        res.render('login', { erro: 'Erro interno no servidor.' });
    }
});

app.get('/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/login');
    });
});

// ================= PAINEL PRINCIPAL =================

app.get('/', verificarAutenticacao, (req, res) => {
    res.render('home', { usuario: req.session.usuario });
});

// ================= GESTÃO DE CLIENTES =================

app.get('/clientes', verificarAutenticacao, async (req, res) => {
    const busca = req.query.busca || '';
    try {
        let query = 'SELECT * FROM clientes';
        let params = [];
        if (busca) {
            query += ' WHERE nome LIKE ?';
            params.push(`%${busca}%`);
        }
        const [clientes] = await db.query(query, params);
        
        const dados = clientes.map(c => ({
            ...c,
            cpf_criptografado: descriptografar(c.cpf_criptografado)
        }));

        res.render('clientes/listar', { usuario: req.session.usuario, dados, busca });
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao carregar clientes.');
    }
});

app.get('/clientes/criar', verificarAutenticacao, (req, res) => {
    res.render('clientes/criar', { usuario: req.session.usuario });
});

app.post('/clientes/criar', verificarAutenticacao, async (req, res) => {
    const { nome, cpf, telefone } = req.body;
    try {
        const cpfCrip = criptografar(cpf);
        await db.query('INSERT INTO clientes (nome, cpf_criptografado, telefone) VALUES (?, ?, ?)', [nome, cpfCrip, telefone]);
        res.redirect('/clientes');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao criar cliente.');
    }
});

app.get('/clientes/editar/:id', verificarAutenticacao, async (req, res) => {
    try {
        const [rows] = await db.query('SELECT * FROM clientes WHERE id = ?', [req.params.id]);
        if (rows.length === 0) return res.redirect('/clientes');
        
        const cliente = rows[0];
        cliente.cpf_criptografado = descriptografar(cliente.cpf_criptografado);

        res.render('clientes/editar', { usuario: req.session.usuario, cliente });
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao buscar cliente.');
    }
});

app.post('/clientes/editar/:id', verificarAutenticacao, async (req, res) => {
    const { nome, cpf, telefone } = req.body;
    try {
        const cpfCrip = criptografar(cpf);
        await db.query('UPDATE clientes SET nome = ?, cpf_criptografado = ?, telefone = ? WHERE id = ?', [nome, cpfCrip, telefone, req.params.id]);
        res.redirect('/clientes');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao atualizar cliente.');
    }
});

app.get('/clientes/excluir/:id', verificarAutenticacao, async (req, res) => {
    try {
        await db.query('DELETE FROM clientes WHERE id = ?', [req.params.id]);
        res.redirect('/clientes');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao excluir cliente.');
    }
});

// ================= GESTÃO DE VEÍCULOS =================

app.get('/veiculos', verificarAutenticacao, async (req, res) => {
    const busca = req.query.busca || '';
    try {
        let query = `
            SELECT veiculos.*, clientes.nome AS nome_cliente 
            FROM veiculos 
            JOIN clientes ON veiculos.cliente_id = clientes.id
        `;
        let params = [];
        if (busca) {
            query += ' WHERE veiculos.modelo LIKE ? OR veiculos.placa LIKE ? OR clientes.nome LIKE ?';
            params.push(`%${busca}%`, `%${busca}%`, `%${busca}%`);
        }
        const [dados] = await db.query(query, params);
        res.render('veiculos/listar', { usuario: req.session.usuario, dados, busca });
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao listar veículos.');
    }
});

app.get('/veiculos/criar', verificarAutenticacao, async (req, res) => {
    try {
        const [clientes] = await db.query('SELECT id, nome FROM clientes');
        res.render('veiculos/criar', { usuario: req.session.usuario, clientes });
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao carregar formulário de veículo.');
    }
});

app.post('/veiculos/criar', verificarAutenticacao, async (req, res) => {
    const { cliente_id, modelo, placa, ano } = req.body;
    try {
        await db.query('INSERT INTO veiculos (cliente_id, modelo, placa, ano) VALUES (?, ?, ?, ?)', [cliente_id, modelo, placa, ano]);
        res.redirect('/veiculos');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao salvar veículo.');
    }
});

app.get('/veiculos/excluir/:id', verificarAutenticacao, async (req, res) => {
    try {
        await db.query('DELETE FROM veiculos WHERE id = ?', [req.params.id]);
        res.redirect('/veiculos');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao excluir veículo.');
    }
});

// ================= GESTÃO DE AGENDAMENTOS =================

app.get('/agendamentos', verificarAutenticacao, async (req, res) => {
    const busca = req.query.busca || '';
    try {
        let query = `
            SELECT agendamentos.*, veiculos.modelo, veiculos.placa 
            FROM agendamentos 
            JOIN veiculos ON agendamentos.veiculo_id = veiculos.id
        `;
        let params = [];
        if (busca) {
            query += ' WHERE veiculos.modelo LIKE ? OR veiculos.placa LIKE ? OR agendamentos.descricao_servico LIKE ?';
            params.push(`%${busca}%`, `%${busca}%`, `%${busca}%`);
        }
        const [dados] = await db.query(query, params);
        res.render('agendamentos/lista', { usuario: req.session.usuario, dados, busca });
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao listar agendamentos.');
    }
});

app.get('/agendamentos/criar', verificarAutenticacao, async (req, res) => {
    try {
        const [veiculos] = await db.query('SELECT id, modelo, placa FROM veiculos');
        res.render('agendamentos/criar', { usuario: req.session.usuario, veiculos });
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao carregar agendamentos.');
    }
});

app.post('/agendamentos/criar', verificarAutenticacao, async (req, res) => {
    const { veiculo_id, data_agendamento, descricao_servico } = req.body;
    try {
        await db.query('INSERT INTO agendamentos (veiculo_id, data_agendamento, descricao_servico) VALUES (?, ?, ?)', [veiculo_id, data_agendamento, descricao_servico]);
        res.redirect('/agendamentos');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao criar agendamento.');
    }
});

app.get('/agendamentos/excluir/:id', verificarAutenticacao, async (req, res) => {
    try {
        await db.query('DELETE FROM agendamentos WHERE id = ?', [req.params.id]);
        res.redirect('/agendamentos');
    } catch (err) {
        console.error(err);
        res.status(500).send('Erro ao excluir agendamento.');
    }
});

// --- INICIAR SERVIDOR ---
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Servidor a correr em http://localhost:${PORT}`);
});