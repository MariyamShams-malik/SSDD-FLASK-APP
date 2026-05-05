from flask import Flask, render_template, request, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, TextAreaField
from wtforms.validators import DataRequired, Email, Length, Regexp
from flask_bcrypt import Bcrypt # Point 5: Password Hashing

app = Flask(__name__)

# Security Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///firstapp.db"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = 'your_secure_lab_key_241529'

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
bcrypt = Bcrypt(app) # Point 5: Initialize Bcrypt

# Point 1: Secure Input Handling - Form Definitions
class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(), 
        Length(min=3, max=50),
        Regexp("^[A-Za-z0-9_]*$", message="Only letters, numbers, underscores allowed")
    ])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])

class ProfileForm(FlaskForm):
    contact_info = StringField('Contact', validators=[DataRequired(), Length(max=200)])
    message = TextAreaField('Message', validators=[Length(max=500)])

# Database Model
class UserData(db.Model):
    sno = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    password = db.Column(db.String(100), nullable=False) # Stores the HASH
    contact_info = db.Column(db.String(200), nullable=True)
    message = db.Column(db.Text, nullable=True)

# Point 4: Secure Error Handling
@app.errorhandler(404)
def not_found(error):
    # Prevents sensitive information disclosure[cite: 1]
    return render_template('404.html'), 404

# Routes
@app.route('/')
def hello_world():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        # Point 5: Secure Password Storage (Hashing)[cite: 1]
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        new_user = UserData(username=form.username.data, password=hashed_pw)
        db.session.add(new_user)
        db.session.commit()
        return redirect('/login')
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        # Point 5: Verify hashed password[cite: 1]
        user = UserData.query.filter_by(username=form.username.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            return redirect('/profile')
    return render_template('login.html', form=form)

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    form = ProfileForm()
    if form.validate_on_submit():
        new_entry = UserData(
            username="Guest", 
            contact_info=form.contact_info.data, 
            message=form.message.data, 
            password="N/A"
        )
        db.session.add(new_entry)
        db.session.commit()
        
    all_data = UserData.query.all()
    return render_template('profile.html', form=form, all_data=all_data)

@app.route('/delete/<int:sno>')
def delete(sno):
    data_to_delete = UserData.query.filter_by(sno=sno).first()
    if data_to_delete:
        db.session.delete(data_to_delete)
        db.session.commit()
    return redirect('/profile')

@app.route('/update/<int:sno>', methods=['GET', 'POST'])
def update(sno):
    data_to_update = UserData.query.filter_by(sno=sno).first()
    form = ProfileForm()
    
    if request.method == 'GET' and data_to_update:
        form.contact_info.data = data_to_update.contact_info
        form.message.data = data_to_update.message

    if form.validate_on_submit():
        if data_to_update:
            data_to_update.contact_info = form.contact_info.data
            data_to_update.message = form.message.data
            db.session.commit()
        return redirect('/profile')
        
    return render_template('update.html', form=form, data=data_to_update)

if __name__ == "__main__":
    app.run(debug=True)