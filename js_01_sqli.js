export function findUser(db, email) {
  const sql = "SELECT id FROM users WHERE email = '" + email + "'";
  return db.query(sql);
}
