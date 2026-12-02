const bcrypt = require('bcryptjs');

async function gerar() {
    const salt = await bcrypt.genSalt(10);
    const hash = await bcrypt.hash('123456', salt);
    console.log("COPIA ESTE HASH:\n" + hash);
}

gerar();