function requireLogin(pool) {
  return async (req, res, next) => {
    if (!req.session || !req.session.userId) {
      return res.redirect('/login');
    }

    try {
      const { rows } = await pool.query(
        'SELECT id, email FROM users WHERE id = $1',
        [req.session.userId]
      );

      if (rows.length === 0) {
        return req.session.destroy(() => {
          res.clearCookie('connect.sid');
          return res.redirect('/login');
        });
      }

      req.user = { id: rows[0].id, email: rows[0].email };
      res.locals.userEmail = rows[0].email;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

module.exports = {
  requireLogin,
};
