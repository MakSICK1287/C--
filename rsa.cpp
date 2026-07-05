// Простая реализация алгоритма RSA на C++
// Демонстрационный вариант: генерация ключей, шифрование и дешифрование
// небольших сообщений (чисел). Для учебных целей.

#include <iostream>
#include <vector>
#include <numeric>
#include <random>
#include <stdexcept>
#include <cstdint>

using u64 = unsigned long long;
using u128 = __uint128_t;

// Быстрое возведение в степень по модулю
u64 powmod(u64 base, u64 exp, u64 mod) {
    u128 result = 1;
    u128 b = base % mod;
    while (exp > 0) {
        if (exp & 1)
            result = (result * b) % mod;
        b = (b * b) % mod;
        exp >>= 1;
    }
    return (u64)result;
}

// Тест Миллера-Рабина на простоту
bool isPrime(u64 n, int iterations = 20) {
    if (n < 2) return false;
    if (n == 2 || n == 3) return true;
    if (n % 2 == 0) return false;

    u64 d = n - 1;
    int r = 0;
    while (d % 2 == 0) {
        d /= 2;
        r++;
    }

    std::mt19937_64 gen(std::random_device{}());
    std::uniform_int_distribution<u64> dist(2, n - 2);

    for (int i = 0; i < iterations; i++) {
        u64 a = dist(gen);
        u64 x = powmod(a, d, n);
        if (x == 1 || x == n - 1) continue;

        bool composite = true;
        for (int j = 0; j < r - 1; j++) {
            x = (u64)((u128)x * x % n);
            if (x == n - 1) {
                composite = false;
                break;
            }
        }
        if (composite) return false;
    }
    return true;
}

// Генерация случайного простого числа заданной битности
u64 generatePrime(int bits) {
    std::mt19937_64 gen(std::random_device{}());
    std::uniform_int_distribution<u64> dist(
        (u64)1 << (bits - 1), ((u64)1 << bits) - 1);

    u64 candidate;
    do {
        candidate = dist(gen) | 1; // делаем нечётным
    } while (!isPrime(candidate));
    return candidate;
}

// Расширенный алгоритм Евклида
// Возвращает НОД(a, b) и коэффициенты x, y: a*x + b*y = НОД(a, b)
long long extGcd(long long a, long long b, long long &x, long long &y) {
    if (b == 0) {
        x = 1;
        y = 0;
        return a;
    }
    long long x1, y1;
    long long g = extGcd(b, a % b, x1, y1);
    x = y1;
    y = x1 - (a / b) * y1;
    return g;
}

// Модульная мультипликативная инверсия
u64 modInverse(u64 e, u64 phi) {
    long long x, y;
    long long g = extGcd((long long)e, (long long)phi, x, y);
    if (g != 1)
        throw std::runtime_error("Обратного элемента не существует");
    long long result = x % (long long)phi;
    if (result < 0) result += phi;
    return (u64)result;
}

// Структура ключей
struct KeyPair {
    u64 n;   // модуль
    u64 e;   // открытая экспонента
    u64 d;   // закрытая экспонента
};
 
// Генерация пары ключей RSA
KeyPair generateKeys(int primeBits = 16) {
    u64 p, q;
    do {
        p = generatePrime(primeBits);
        q = generatePrime(primeBits);
    } while (p == q);

    u64 n = p * q;
    u64 phi = (p - 1) * (q - 1);

    u64 e = 65537; // стандартное значение открытой экспоненты
    if (e >= phi || std::gcd(e, phi) != 1) {
        e = 3;
        while (std::gcd(e, phi) != 1) e += 2;
    }

    u64 d = modInverse(e, phi);

    return {n, e, d};
}

// Шифрование одного числа
u64 encrypt(u64 m, u64 e, u64 n) {
    if (m >= n)
        throw std::runtime_error("Сообщение должно быть меньше n");
    return powmod(m, e, n);
}

// Дешифрование одного числа
u64 decrypt(u64 c, u64 d, u64 n) {
    return powmod(c, d, n);
}

// Шифрование строки (побайтово)
std::vector<u64> encryptString(const std::string &text, u64 e, u64 n) {
    std::vector<u64> result;
    for (unsigned char ch : text)
        result.push_back(encrypt((u64)ch, e, n));
    return result;
}

// Дешифрование строки
std::string decryptString(const std::vector<u64> &cipher, u64 d, u64 n) {
    std::string result;
    for (u64 c : cipher)
        result += (char)decrypt(c, d, n);
    return result;
}

int main() {
    std::cout << "Генерация ключей RSA...\n";
    KeyPair keys = generateKeys(16); // простые числа ~16 бит -> n ~32 бита

    std::cout << "n = " << keys.n << "\n";
    std::cout << "Открытый ключ (e, n): (" << keys.e << ", " << keys.n << ")\n";
    std::cout << "Закрытый ключ (d, n): (" << keys.d << ", " << keys.n << ")\n\n";

    std::string message = "!";
    std::cout << "Исходное сообщение: " << message << "\n";

    auto cipher = encryptString(message, keys.e, keys.n);
    std::cout << "Зашифрованные байты: ";
    for (u64 c : cipher) std::cout << c << " ";
    std::cout << "\n";

    std::string decrypted = decryptString(cipher, keys.d, keys.n);
    std::cout << "Расшифрованное сообщение: " << decrypted << "\n";

    // Демонстрация шифрования одного числа
    u64 m = 42;
    u64 c = encrypt(m, keys.e, keys.n);
    u64 back = decrypt(c, keys.d, keys.n);
    std::cout << "\nПроверка на числе: m=" << m
              << " -> c=" << c
              << " -> обратно m=" << back << "\n";

    return 0;
}
