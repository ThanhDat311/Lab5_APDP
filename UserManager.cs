using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
// No need for 'using BCrypt.Net;' if using full qualification below

namespace Lab5
{
    public class User
    {
        public string Username { get; set; }
        public string PasswordHash { get; set; } // Store hashed passwords instead of plain text
    }

    public class UserManager
    {
        private List<User> _users = new List<User>();

        private bool IsValidScript(string input)
        {
            // Allow Latin, numbers, and Hebrew characters (U+0590–U+05FF)
            var allowedChars = new Regex(@"^[a-zA-Z0-9\u0590-\u05FF]+$");
            return allowedChars.IsMatch(input);
        }

        public bool Register(string username, string password)
        {
            // Trim whitespace
            username = username?.Trim();
            password = password?.Trim();

            // Validate input
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                return false; // Changed from throw to return false for consistency with Login

            // Check maximum length
            if (username.Length > 256 || password.Length > 256)
                return false; // Changed from throw

            // Check password length for basic security
            if (password.Length < 6)
                return false; // Changed from throw

            // Check if username contains only specific scripts (removed for password to allow special characters)
            if (!IsValidScript(username))
                return false;

            // Normalize username to lowercase for case-insensitive check
            username = username.ToLower();

            // Check if username already exists (case-insensitive)
            if (_users.Any(u => u.Username.ToLower().Equals(username)))
                return false; // Username already exists

            // Hash the password before storing
            string passwordHash = BCrypt.Net.BCrypt.HashPassword(password);

            // Add new user with hashed password (store normalized username)
            _users.Add(new User { Username = username, PasswordHash = passwordHash });
            return true;
        }

        public bool Login(string username, string password)
        {
            // Trim whitespace
            username = username?.Trim();
            password = password?.Trim();

            // Validate input
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                return false;

            // Check maximum length
            if (username.Length > 256 || password.Length > 256)
                return false;

            // Normalize username to lowercase for case-insensitive lookup
            username = username.ToLower();

            // Find user and verify password (case-insensitive username)
            var user = _users.FirstOrDefault(u => u.Username.ToLower().Equals(username));
            if (user == null)
                return false;

            // Verify password against hash
            return BCrypt.Net.BCrypt.Verify(password, user.PasswordHash);
        }

        public int GetUserCount()
        {
            return _users.Count;
        }
    }
}