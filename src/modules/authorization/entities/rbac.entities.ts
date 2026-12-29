import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  OneToMany,
  PrimaryColumn,
  PrimaryGeneratedColumn,
  Unique,
  UpdateDateColumn,
} from 'typeorm';

@Entity('roles')
export class RoleEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 64, unique: true })
  name!: string;

  @Column({ type: 'varchar', length: 500, nullable: true })
  description!: string | null;

  @CreateDateColumn({ type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ type: 'timestamptz' })
  updatedAt!: Date;
}

@Entity('permissions')
export class PermissionEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 64, unique: true })
  name!: string;

  @Column({ type: 'varchar', length: 500, nullable: true })
  description!: string | null;

  @OneToMany(() => PermissionActionEntity, (pa) => pa.permission)
  actions!: PermissionActionEntity[];

  @CreateDateColumn({ type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ type: 'timestamptz' })
  updatedAt!: Date;
}

@Entity('permission_actions')
@Unique(['permissionId', 'action'])
export class PermissionActionEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Index()
  @Column({ type: 'uuid' })
  permissionId!: string;

  @Column({ type: 'varchar', length: 64 })
  action!: string;

  @ManyToOne(() => PermissionEntity, (p) => p.actions, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'permissionId' })
  permission!: PermissionEntity;
}

@Entity('grants')
@Unique(['roleId', 'permissionId'])
export class GrantEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Index()
  @Column({ type: 'uuid' })
  roleId!: string;

  @Index()
  @Column({ type: 'uuid' })
  permissionId!: string;

  @Column({ type: 'boolean', default: false })
  allActions!: boolean;

  @ManyToOne(() => RoleEntity, { onDelete: 'RESTRICT' })
  @JoinColumn({ name: 'roleId' })
  role!: RoleEntity;

  @ManyToOne(() => PermissionEntity, { onDelete: 'RESTRICT' })
  @JoinColumn({ name: 'permissionId' })
  permission!: PermissionEntity;

  @OneToMany(() => GrantActionEntity, (ga) => ga.grant)
  actions!: GrantActionEntity[];

  @CreateDateColumn({ type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ type: 'timestamptz' })
  updatedAt!: Date;
}

@Entity('grant_actions')
@Unique(['grantId', 'action'])
export class GrantActionEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Index()
  @Column({ type: 'uuid' })
  grantId!: string;

  @Column({ type: 'varchar', length: 64 })
  action!: string;

  @ManyToOne(() => GrantEntity, (g) => g.actions, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'grantId' })
  grant!: GrantEntity;
}

@Entity('user_roles')
@Unique(['userId', 'roleId'])
export class UserRoleEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Index()
  @Column({ type: 'uuid' })
  userId!: string;

  @Index()
  @Column({ type: 'uuid' })
  roleId!: string;

  @ManyToOne(() => RoleEntity, { onDelete: 'RESTRICT' })
  @JoinColumn({ name: 'roleId' })
  role!: RoleEntity;

  @CreateDateColumn({ type: 'timestamptz' })
  createdAt!: Date;
}

@Entity('rbac_policy_state')
export class RbacPolicyStateEntity {
  @PrimaryColumn({ type: 'int', default: 1 })
  id!: number;

  @Column({ type: 'bigint', default: '1' })
  version!: string;

  @UpdateDateColumn({ type: 'timestamptz' })
  updatedAt!: Date;
}
