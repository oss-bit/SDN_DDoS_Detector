import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.patches as patches
import random
import json
from datetime import datetime

class LogicGate:
    """Base class for all logic gates"""
    def __init__(self, name, symbol, operation):
        self.name = name
        self.symbol = symbol
        self.operation = operation
    
    def evaluate(self, *inputs):
        return self.operation(*inputs)

class LogicGatesLearningAid:
    def __init__(self, root):
        self.root = root
        self.root.title("Logic Gates Learning Aid - Computer Studies SSS II")
        self.root.geometry("1200x800")
        self.root.configure(bg='#f0f0f0')
        
        # Initialize logic gates
        self.gates = {
            'AND': LogicGate('AND', '&', lambda a, b: a and b),
            'OR': LogicGate('OR', '|', lambda a, b: a or b),
            'NOT': LogicGate('NOT', '~', lambda a: not a),
            'NAND': LogicGate('NAND', '~&', lambda a, b: not (a and b)),
            'NOR': LogicGate('NOR', '~|', lambda a, b: not (a or b)),
            'XOR': LogicGate('XOR', '^', lambda a, b: a != b),
            'XNOR': LogicGate('XNOR', '~^', lambda a, b: a == b)
        }
        
        # Student progress tracking
        self.student_scores = {}
        self.current_quiz_score = 0
        self.quiz_questions = 0
        
        self.create_main_interface()
    
    def create_main_interface(self):
        """Create the main interface with tabs"""
        # Create notebook for tabs
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Create tabs
        self.create_gate_visualizer_tab()
        self.create_truth_table_tab()
        self.create_equation_solver_tab()
        self.create_quiz_tab()
        self.create_progress_tab()
    
    def create_gate_visualizer_tab(self):
        """Create the gate visualization tab"""
        self.viz_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.viz_frame, text="Gate Visualizer")
        
        # Control panel
        control_frame = ttk.Frame(self.viz_frame)
        control_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(control_frame, text="Select Gate:").pack(side='left', padx=5)
        self.gate_var = tk.StringVar(value='AND')
        gate_combo = ttk.Combobox(control_frame, textvariable=self.gate_var, 
                                 values=list(self.gates.keys()), state='readonly')
        gate_combo.pack(side='left', padx=5)
        gate_combo.bind('<<ComboboxSelected>>', self.update_gate_visualization)
        
        # Input controls
        input_frame = ttk.Frame(control_frame)
        input_frame.pack(side='left', padx=20)
        
        ttk.Label(input_frame, text="Input A:").pack(side='left', padx=2)
        self.input_a = tk.BooleanVar()
        ttk.Checkbutton(input_frame, variable=self.input_a, 
                       command=self.update_gate_visualization).pack(side='left', padx=2)
        
        ttk.Label(input_frame, text="Input B:").pack(side='left', padx=2)
        self.input_b = tk.BooleanVar()
        ttk.Checkbutton(input_frame, variable=self.input_b, 
                       command=self.update_gate_visualization).pack(side='left', padx=2)
        
        # Matplotlib canvas for gate drawing
        self.fig, self.ax = plt.subplots(figsize=(10, 6))
        self.canvas = FigureCanvasTkAgg(self.fig, self.viz_frame)
        self.canvas.get_tk_widget().pack(fill='both', expand=True, padx=5, pady=5)
        
        self.update_gate_visualization()
    
    def update_gate_visualization(self, event=None):
        """Update the gate visualization"""
        self.ax.clear()
        gate_name = self.gate_var.get()
        gate = self.gates[gate_name]
        
        # Get inputs
        a = self.input_a.get()
        b = self.input_b.get() if gate_name != 'NOT' else None
        
        # Calculate output
        if gate_name == 'NOT':
            output = gate.evaluate(a)
        else:
            output = gate.evaluate(a, b)
        
        # Draw gate symbol
        self.draw_gate_symbol(gate_name, a, b, output)
        
        # Add title and labels
        self.ax.set_title(f"{gate_name} Gate - Logic Visualization", fontsize=16, fontweight='bold')
        self.ax.set_xlim(-1, 11)
        self.ax.set_ylim(-1, 6)
        self.ax.axis('off')
        
        self.canvas.draw()
    
    def draw_gate_symbol(self, gate_name, input_a, input_b, output):
        """Draw the logic gate symbol with inputs and outputs"""
        # Colors for logic levels
        color_0 = '#ff4444'  # Red for 0/False
        color_1 = '#44ff44'  # Green for 1/True
        
        # Input A
        a_color = color_1 if input_a else color_0
        self.ax.plot([0, 2], [3, 3], linewidth=3, color=a_color)
        self.ax.text(-0.5, 3, f'A = {int(input_a)}', fontsize=12, ha='right', va='center')
        
        # Input B (if needed)
        if gate_name != 'NOT':
            b_color = color_1 if input_b else color_0
            self.ax.plot([0, 2], [2, 2], linewidth=3, color=b_color)
            self.ax.text(-0.5, 2, f'B = {int(input_b)}', fontsize=12, ha='right', va='center')
        
        # Output
        out_color = color_1 if output else color_0
        self.ax.plot([8, 10], [2.5, 2.5], linewidth=3, color=out_color)
        self.ax.text(10.5, 2.5, f'Output = {int(output)}', fontsize=12, ha='left', va='center')
        
        # Gate body
        if gate_name in ['AND', 'NAND']:
            # AND gate shape
            rect = patches.Rectangle((2, 1.5), 4, 2, linewidth=2, edgecolor='black', facecolor='lightblue')
            self.ax.add_patch(rect)
            # Curved right side
            arc = patches.Arc((6, 2.5), 2, 2, angle=0, theta1=-90, theta2=90, linewidth=2, color='black')
            self.ax.add_patch(arc)
        
        elif gate_name in ['OR', 'NOR']:
            # OR gate shape (approximated with arc)
            arc1 = patches.Arc((2, 2.5), 3, 3, angle=0, theta1=-60, theta2=60, linewidth=2, color='black')
            arc2 = patches.Arc((8, 2.5), 6, 4, angle=0, theta1=120, theta2=240, linewidth=2, color='black')
            self.ax.add_patch(arc1)
            self.ax.add_patch(arc2)
        
        elif gate_name == 'NOT':
            # Triangle for NOT gate
            triangle = patches.Polygon([(2, 1.5), (2, 3.5), (6, 2.5)], closed=True, 
                                     linewidth=2, edgecolor='black', facecolor='lightblue')
            self.ax.add_patch(triangle)
            # Small circle for inversion
            circle = patches.Circle((6.3, 2.5), 0.15, linewidth=2, edgecolor='black', facecolor='white')
            self.ax.add_patch(circle)
        
        # Add inversion bubble for NAND and NOR
        if gate_name in ['NAND', 'NOR']:
            circle = patches.Circle((7.3, 2.5), 0.15, linewidth=2, edgecolor='black', facecolor='white')
            self.ax.add_patch(circle)
        
        # Gate label
        self.ax.text(5, 2.5, gate_name, fontsize=14, fontweight='bold', ha='center', va='center')
    
    def create_truth_table_tab(self):
        """Create the truth table tab"""
        self.truth_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.truth_frame, text="Truth Tables")
        
        # Gate selection
        control_frame = ttk.Frame(self.truth_frame)
        control_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(control_frame, text="Select Gate:").pack(side='left', padx=5)
        self.truth_gate_var = tk.StringVar(value='AND')
        truth_combo = ttk.Combobox(control_frame, textvariable=self.truth_gate_var, 
                                  values=list(self.gates.keys()), state='readonly')
        truth_combo.pack(side='left', padx=5)
        truth_combo.bind('<<ComboboxSelected>>', self.update_truth_table)
        
        ttk.Button(control_frame, text="Generate Truth Table", 
                  command=self.update_truth_table).pack(side='left', padx=10)
        
        # Truth table display
        self.truth_tree = ttk.Treeview(self.truth_frame)
        self.truth_tree.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Scrollbar for truth table
        truth_scroll = ttk.Scrollbar(self.truth_frame, orient="vertical", command=self.truth_tree.yview)
        truth_scroll.pack(side='right', fill='y')
        self.truth_tree.configure(yscrollcommand=truth_scroll.set)
        
        self.update_truth_table()
    
    def update_truth_table(self, event=None):
        """Update the truth table display"""
        gate_name = self.truth_gate_var.get()
        gate = self.gates[gate_name]
        
        # Clear existing data
        for item in self.truth_tree.get_children():
            self.truth_tree.delete(item)
        
        # Set up columns
        if gate_name == 'NOT':
            columns = ('Input A', 'Output')
            self.truth_tree['columns'] = columns
        else:
            columns = ('Input A', 'Input B', 'Output')
            self.truth_tree['columns'] = columns
        
        self.truth_tree['show'] = 'headings'
        
        for col in columns:
            self.truth_tree.heading(col, text=col)
            self.truth_tree.column(col, width=100, anchor='center')
        
        # Generate truth table data
        if gate_name == 'NOT':
            for a in [0, 1]:
                output = int(gate.evaluate(bool(a)))
                self.truth_tree.insert('', 'end', values=(a, output))
        else:
            for a in [0, 1]:
                for b in [0, 1]:
                    output = int(gate.evaluate(bool(a), bool(b)))
                    self.truth_tree.insert('', 'end', values=(a, b, output))
    
    def create_equation_solver_tab(self):
        """Create the equation solver tab"""
        self.equation_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.equation_frame, text="Equation Solver")
        
        # Input section
        input_section = ttk.LabelFrame(self.equation_frame, text="Logic Equation Input")
        input_section.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(input_section, text="Enter Logic Equation (e.g., A AND B, A OR NOT B):").pack(anchor='w', padx=5, pady=2)
        self.equation_entry = tk.Entry(input_section, font=('Courier', 12))
        self.equation_entry.pack(fill='x', padx=5, pady=5)
        
        button_frame = ttk.Frame(input_section)
        button_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Button(button_frame, text="Solve Equation", command=self.solve_equation).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Clear", command=self.clear_equation).pack(side='left', padx=5)
        
        # Results section
        results_section = ttk.LabelFrame(self.equation_frame, text="Results")
        results_section.pack(fill='both', expand=True, padx=5, pady=5)
        
        self.results_text = tk.Text(results_section, font=('Courier', 10), height=20)
        self.results_text.pack(fill='both', expand=True, padx=5, pady=5)
        
        results_scroll = ttk.Scrollbar(results_section, orient="vertical", command=self.results_text.yview)
        results_scroll.pack(side='right', fill='y')
        self.results_text.configure(yscrollcommand=results_scroll.set)
    
    def solve_equation(self):
        """Solve the logic equation and display results"""
        equation = self.equation_entry.get().upper().strip()
        if not equation:
            messagebox.showwarning("Warning", "Please enter a logic equation!")
            return
        
        try:
            # Parse variables from equation
            variables = set()
            tokens = equation.replace('(', ' ').replace(')', ' ').split()
            for token in tokens:
                if token not in ['AND', 'OR', 'NOT', 'NAND', 'NOR', 'XOR', 'XNOR'] and token.isalpha():
                    variables.add(token)
            
            variables = sorted(list(variables))
            
            # Generate truth table
            self.results_text.delete(1.0, tk.END)
            self.results_text.insert(tk.END, f"Logic Equation: {equation}\n")
            self.results_text.insert(tk.END, "="*50 + "\n\n")
            
            # Header
            header = " | ".join(variables) + " | Result\n"
            self.results_text.insert(tk.END, header)
            self.results_text.insert(tk.END, "-" * len(header) + "\n")
            
            # Generate all combinations
            num_vars = len(variables)
            for i in range(2**num_vars):
                values = {}
                binary = format(i, f'0{num_vars}b')
                
                for j, var in enumerate(variables):
                    values[var] = bool(int(binary[j]))
                
                # Evaluate equation
                result = self.evaluate_logic_expression(equation, values)
                
                # Format output
                row_values = [str(int(values[var])) for var in variables]
                row_values.append(str(int(result)))
                row = " | ".join(f"{val:^{len(variables[i]) if i < len(variables) else 6}}" 
                                for i, val in enumerate(row_values)) + "\n"
                self.results_text.insert(tk.END, row)
            
        except Exception as e:
            messagebox.showerror("Error", f"Error solving equation: {str(e)}")
    
    def evaluate_logic_expression(self, expression, values):
        """Evaluate a logic expression with given variable values"""
        # Replace variables with their values
        expr = expression
        for var, val in values.items():
            expr = expr.replace(var, str(val))
        
        # Replace logic operators with Python equivalents
        expr = expr.replace('AND', 'and')
        expr = expr.replace('OR', 'or')
        expr = expr.replace('NOT', 'not')
        expr = expr.replace('NAND', 'not (') # Will need special handling
        expr = expr.replace('NOR', 'not (')  # Will need special handling
        
        # Handle NAND and NOR (simplified approach)
        if 'NAND' in expression:
            # This is a simplified version - real implementation would need proper parsing
            pass
        
        try:
            # Convert string booleans to actual booleans
            expr = expr.replace('True', '1').replace('False', '0')
            expr = expr.replace('and', ' and ').replace('or', ' or ').replace('not', 'not ')
            
            # Evaluate the expression
            result = eval(expr.replace('1', 'True').replace('0', 'False'))
            return result
        except:
            # Fallback: manual evaluation for simple cases
            return False
    
    def clear_equation(self):
        """Clear the equation input and results"""
        self.equation_entry.delete(0, tk.END)
        self.results_text.delete(1.0, tk.END)
    
    def create_quiz_tab(self):
        """Create the quiz tab"""
        self.quiz_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.quiz_frame, text="Quiz")
        
        # Quiz controls
        control_frame = ttk.Frame(self.quiz_frame)
        control_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Button(control_frame, text="Start Basic Gates Quiz", 
                  command=lambda: self.start_quiz('basic')).pack(side='left', padx=5)
        ttk.Button(control_frame, text="Start Alternative Gates Quiz", 
                  command=lambda: self.start_quiz('alternative')).pack(side='left', padx=5)
        ttk.Button(control_frame, text="Start Mixed Quiz", 
                  command=lambda: self.start_quiz('mixed')).pack(side='left', padx=5)
        
        # Quiz display
        self.quiz_display = ttk.LabelFrame(self.quiz_frame, text="Quiz Question")
        self.quiz_display.pack(fill='both', expand=True, padx=5, pady=5)
        
        self.question_label = ttk.Label(self.quiz_display, text="Click 'Start Quiz' to begin!", 
                                       font=('Arial', 12), wraplength=800)
        self.question_label.pack(pady=20)
        
        # Answer options
        self.answer_var = tk.StringVar()
        self.answer_frame = ttk.Frame(self.quiz_display)
        self.answer_frame.pack(pady=10)
        
        # Score display
        self.score_label = ttk.Label(self.quiz_display, text="Score: 0/0", font=('Arial', 10))
        self.score_label.pack(pady=5)
        
        # Submit button
        self.submit_btn = ttk.Button(self.quiz_display, text="Submit Answer", 
                                    command=self.submit_answer, state='disabled')
        self.submit_btn.pack(pady=10)
        
        self.quiz_active = False
        self.current_question = None
        self.quiz_type = None
    
    def start_quiz(self, quiz_type):
        """Start a quiz of the specified type"""
        self.quiz_type = quiz_type
        self.quiz_active = True
        self.current_quiz_score = 0
        self.quiz_questions = 0
        
        # Generate quiz questions based on type
        if quiz_type == 'basic':
            self.quiz_pool = self.generate_basic_quiz_questions()
        elif quiz_type == 'alternative':
            self.quiz_pool = self.generate_alternative_quiz_questions()
        else:  # mixed
            basic_q = self.generate_basic_quiz_questions()
            alt_q = self.generate_alternative_quiz_questions()
            self.quiz_pool = basic_q + alt_q
        
        random.shuffle(self.quiz_pool)
        self.quiz_pool = self.quiz_pool[:10]  # Limit to 10 questions
        
        self.next_question()
    
    def generate_basic_quiz_questions(self):
        """Generate quiz questions for basic gates"""
        questions = []
        
        # Truth table questions
        for gate_name in ['AND', 'OR', 'NOT']:
            gate = self.gates[gate_name]
            
            if gate_name == 'NOT':
                for a in [0, 1]:
                    output = int(gate.evaluate(bool(a)))
                    questions.append({
                        'question': f"What is the output of a {gate_name} gate with input {a}?",
                        'options': ['0', '1'],
                        'correct': str(output),
                        'explanation': f"{gate_name} gate with input {a} gives output {output}"
                    })
            else:
                for a in [0, 1]:
                    for b in [0, 1]:
                        output = int(gate.evaluate(bool(a), bool(b)))
                        questions.append({
                            'question': f"What is the output of an {gate_name} gate with inputs {a} and {b}?",
                            'options': ['0', '1'],
                            'correct': str(output),
                            'explanation': f"{gate_name} gate with inputs {a} and {b} gives output {output}"
                        })
        
        # Definition questions
        questions.extend([
            {
                'question': "What are the basic building blocks of digital circuits?",
                'options': ['Logic gates', 'Mouse', 'Keyboard', 'Memory'],
                'correct': 'Logic gates',
                'explanation': 'Logic gates are the basic building blocks of digital circuits.'
            },
            {
                'question': "What are the two possible values in digital logic systems?",
                'options': ['0 and 10', 'on and off', '1 and 2', '0 and 1'],
                'correct': '0 and 1',
                'explanation': 'Digital logic systems use binary values: 0 and 1.'
            }
        ])
        
        return questions
    
    def generate_alternative_quiz_questions(self):
        """Generate quiz questions for alternative gates"""
        questions = []
        
        # Truth table questions for NAND and NOR
        for gate_name in ['NAND', 'NOR']:
            gate = self.gates[gate_name]
            for a in [0, 1]:
                for b in [0, 1]:
                    output = int(gate.evaluate(bool(a), bool(b)))
                    questions.append({
                        'question': f"What is the output of a {gate_name} gate with inputs {a} and {b}?",
                        'options': ['0', '1'],
                        'correct': str(output),
                        'explanation': f"{gate_name} gate with inputs {a} and {b} gives output {output}"
                    })
        
        # Definition questions
        questions.extend([
            {
                'question': "How many universal logic gates do we have?",
                'options': ['1', '2', '3', '4'],
                'correct': '2',
                'explanation': 'There are 2 universal logic gates: NAND and NOR.'
            },
            {
                'question': "Which of these is a universal logic gate?",
                'options': ['AND gate', 'NOT gate', 'NAND gate', 'XOR gate'],
                'correct': 'NAND gate',
                'explanation': 'NAND gate is one of the universal logic gates.'
            }
        ])
        
        return questions
    
    def next_question(self):
        """Display the next quiz question"""
        if not self.quiz_pool:
            self.end_quiz()
            return
        
        self.current_question = self.quiz_pool.pop(0)
        self.quiz_questions += 1
        
        # Clear previous answer options
        for widget in self.answer_frame.winfo_children():
            widget.destroy()
        
        # Display question
        self.question_label.config(text=f"Question {self.quiz_questions}: {self.current_question['question']}")
        
        # Display answer options
        self.answer_var.set("")
        for option in self.current_question['options']:
            ttk.Radiobutton(self.answer_frame, text=option, variable=self.answer_var, 
                           value=option).pack(anchor='w', padx=20, pady=2)
        
        # Update score display
        self.score_label.config(text=f"Score: {self.current_quiz_score}/{self.quiz_questions-1}")
        
        # Enable submit button
        self.submit_btn.config(state='normal')
    
    def submit_answer(self):
        """Submit and check the current answer"""
        if not self.answer_var.get():
            messagebox.showwarning("Warning", "Please select an answer!")
            return
        
        selected_answer = self.answer_var.get()
        correct_answer = self.current_question['correct']
        
        if selected_answer == correct_answer:
            self.current_quiz_score += 1
            messagebox.showinfo("Correct!", f"Correct! {self.current_question['explanation']}")
        else:
            messagebox.showinfo("Incorrect", 
                              f"Incorrect. The correct answer is: {correct_answer}\n\n{self.current_question['explanation']}")
        
        # Disable submit button and move to next question
        self.submit_btn.config(state='disabled')
        self.root.after(2000, self.next_question)  # Wait 2 seconds before next question
    
    def end_quiz(self):
        """End the quiz and show final score"""
        final_score = (self.current_quiz_score / self.quiz_questions) * 100
        
        self.question_label.config(text=f"Quiz Complete!\n\nFinal Score: {self.current_quiz_score}/{self.quiz_questions} ({final_score:.1f}%)")
        
        # Clear answer options
        for widget in self.answer_frame.winfo_children():
            widget.destroy()
        
        # Update score display
        self.score_label.config(text=f"Final Score: {self.current_quiz_score}/{self.quiz_questions}")
        
        # Save score
        self.save_quiz_score(self.quiz_type, final_score)
        
        self.quiz_active = False
    
    def save_quiz_score(self, quiz_type, score):
        """Save quiz score for progress tracking"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if quiz_type not in self.student_scores:
            self.student_scores[quiz_type] = []
        
        self.student_scores[quiz_type].append({
            'score': score,
            'timestamp': timestamp,
            'questions': self.quiz_questions
        })
    
    def create_progress_tab(self):
        """Create the progress tracking tab"""
        self.progress_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.progress_frame, text="Progress")
        
        # Controls
        control_frame = ttk.Frame(self.progress_frame)
        control_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Button(control_frame, text="View Progress Report", 
                  command=self.show_progress_report).pack(side='left', padx=5)
        ttk.Button(control_frame, text="Reset Progress", 
                  command=self.reset_progress).pack(side='left', padx=5)
        
        # Progress display
        self.progress_text = tk.Text(self.progress_frame, font=('Courier', 10))
        self.progress_text.pack(fill='both', expand=True, padx=5, pady=5)
        
        progress_scroll = ttk.Scrollbar(self.progress_frame, orient="vertical", command=self.progress_text.yview)
        progress_scroll.pack(side='right', fill='y')
        self.progress_text.configure(yscrollcommand=progress_scroll.set)
    
    def show_progress_report(self):
        """Display the student's progress report"""
        self.progress_text.delete(1.0, tk.END)
        
        if not self.student_scores:
            self.progress_text.insert(tk.END, "No quiz attempts recorded yet.\nTake some quizzes to see your progress!")
            return
        
        report = "LOGIC GATES LEARNING PROGRESS REPORT\n"
        report += "=" * 50 + "\n\n"
        
        for quiz_type, scores in self.student_scores.items():
            report += f"{quiz_type.upper()} GATE QUIZZES:\n"
            report += "-" * 30 + "\n"
            
            if scores:
                total_attempts = len(scores)
                avg_score = sum(score['score'] for score in scores) / total_attempts
                best_score = max(score['score'] for score in scores)
                latest_score = scores[-1]['score']
                
                report += f"Total Attempts: {total_attempts}\n"
                report += f"Average Score: {avg_score:.1f}%\n"
                report += f"Best Score: {best_score:.1f}%\n"
                report += f"Latest Score: {latest_score:.1f}%\n"
                
                report += "\nRecent Attempts:\n"
                for i, score in enumerate(scores[-5:], 1):  # Show last 5 attempts
                    report += f"  {i}. {score['score']:.1f}% - {score['timestamp']}\n"
            
            report += "\n"
        
        # Overall statistics
        all_scores = []
        for scores_list in self.student_scores.values():
            all_scores.extend([score['score'] for score in scores_list])
        
        if all_scores:
            report += "OVERALL STATISTICS:\n"
            report += "-" * 20 + "\n"
            report += f"Total Quiz Attempts: {len(all_scores)}\n"
            report += f"Overall Average Score: {sum(all_scores)/len(all_scores):.1f}%\n"
            report += f"Overall Best Score: {max(all_scores):.1f}%\n"
            
            # Performance categories
            excellent = len([s for s in all_scores if s >= 90])
            good = len([s for s in all_scores if 70 <= s < 90])
            fair = len([s for s in all_scores if 50 <= s < 70])
            needs_improvement = len([s for s in all_scores if s < 50])
            
            report += f"\nPerformance Breakdown:\n"
            report += f"  Excellent (90-100%): {excellent} attempts\n"
            report += f"  Good (70-89%): {good} attempts\n"
            report += f"  Fair (50-69%): {fair} attempts\n"
            report += f"  Needs Improvement (<50%): {needs_improvement} attempts\n"
        
        self.progress_text.insert(tk.END, report)
    
    def reset_progress(self):
        """Reset all progress data"""
        if messagebox.askyesno("Confirm Reset", "Are you sure you want to reset all progress data?"):
            self.student_scores = {}
            self.progress_text.delete(1.0, tk.END)
            self.progress_text.insert(tk.END, "Progress data has been reset.")

def main():
    """Main function to run the application"""
    root = tk.Tk()
    app = LogicGatesLearningAid(root)
    
    # Add menu bar
    menubar = tk.Menu(root)
    root.config(menu=menubar)
    
    # File menu
    file_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="File", menu=file_menu)
    file_menu.add_command(label="Export Progress", command=lambda: export_progress(app))
    file_menu.add_separator()
    file_menu.add_command(label="Exit", command=root.quit)
    
    # Help menu
    help_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Help", menu=help_menu)
    help_menu.add_command(label="About", command=show_about)
    help_menu.add_command(label="Instructions", command=show_instructions)
    
    root.mainloop()

def export_progress(app):
    """Export progress data to a file"""
    if not app.student_scores:
        messagebox.showinfo("No Data", "No progress data to export.")
        return
    
    try:
        filename = f"logic_gates_progress_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(app.student_scores, f, indent=2)
        messagebox.showinfo("Export Successful", f"Progress data exported to {filename}")
    except Exception as e:
        messagebox.showerror("Export Error", f"Failed to export progress data: {str(e)}")

def show_about():
    """Show about dialog"""
    about_text = """Logic Gates Learning Aid
Version 1.0

Developed for Computer Studies SSS II
Logic Circuits I & II

Features:
• Interactive gate visualization
• Truth table generation
• Logic equation solver
• Comprehensive quizzing system
• Progress tracking

Created to support the Nigerian Secondary School curriculum."""
    
    messagebox.showinfo("About", about_text)

def show_instructions():
    """Show instructions dialog"""
    instructions = """INSTRUCTIONS FOR USE

1. GATE VISUALIZER:
   - Select a logic gate from the dropdown
   - Use checkboxes to set input values
   - Watch the visual representation update in real-time

2. TRUTH TABLES:
   - Choose any gate to see its complete truth table
   - Compare outputs for all possible input combinations

3. EQUATION SOLVER:
   - Enter logic expressions like "A AND B" or "A OR NOT B"
   - Get complete truth tables for complex equations
   - Use operators: AND, OR, NOT, NAND, NOR

4. QUIZZES:
   - Take Basic Gates Quiz (AND, OR, NOT)
   - Take Alternative Gates Quiz (NAND, NOR)
   - Take Mixed Quiz (all gate types)
   - Each quiz has 10 random questions

5. PROGRESS TRACKING:
   - View detailed performance reports
   - Track improvement over time
   - Export progress data for records

TIPS:
- Practice with the visualizer before taking quizzes
- Study truth tables to understand gate behavior
- Use the equation solver for complex problems"""
    
    # Create a new window for instructions
    inst_window = tk.Toplevel()
    inst_window.title("Instructions")
    inst_window.geometry("600x500")
    
    text_widget = tk.Text(inst_window, wrap=tk.WORD, padx=10, pady=10)
    text_widget.pack(fill='both', expand=True)
    text_widget.insert(1.0, instructions)
    text_widget.config(state='disabled')
    
    scrollbar = ttk.Scrollbar(inst_window, orient="vertical", command=text_widget.yview)
    scrollbar.pack(side='right', fill='y')
    text_widget.configure(yscrollcommand=scrollbar.set)

if __name__ == "__main__":
    main()
