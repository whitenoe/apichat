const bcrypt = require('bcryptjs');

const hash = '$2a$10$PkiAY8mfXgTveop1WML1YuXZPm8Mye.O.PcmTLjvnV8ymN5Y.KiMW';

async function test() {
    console.log(
        'Password doni123:',
        await bcrypt.compare('doni123', hash)
    );
}

test();
